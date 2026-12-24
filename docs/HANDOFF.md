# Hand-off

The current state of Folio, for whoever picks the work up next — a person or
an agent. It describes what exists now. It is rewritten with every public
update rather than appended to, so there is no history to dig through.

Version: **0.4.16**.

## What Folio is

A team wiki whose content lives in Git. People write in the browser, together
and in real time; AI agents read and write the same pages through MCP; a space
can be published as a read-only website. One server process, PostgreSQL, Redis,
and a directory of Git repositories; optionally clustered across several
processes in hot-standby or experimental active-active mode (see "Clustering").

The Codex plugin bundles folio-wiki and folio-artifacts. Edit the canonical skills under skills/ and sync plugin copies before publishing.

## How it is put together

| Part | What it does |
|---|---|
| `server/` | Fastify: REST API, authentication and access, Git synchronization, real-time collaboration, MCP, the assistant runtime, import and export |
| `web/` | React 19 interface: CodeMirror 6 editor, data tables, Excalidraw whiteboards, administration |
| `shared/` | Contracts between server and client (`contracts.ts`), the data-table codec, form codec |
| `db/migrations/` | Forward-only SQL migrations, applied at startup |

| Storage | Holds | Can it be rebuilt? |
|---|---|---|
| Git repositories (`data/repos/<space>/`) | All page content | It is the source |
| PostgreSQL | Accounts, access rights, sessions, tokens, the search index, page order for file pages, collaborative-editing snapshots (and with them whiteboard reactions), backups of live text the server replaced, trash records, notifications, the publishing settings of public sites, shared AI keys (encrypted), assistant conversations and analytics, the per-reader state of artifacts (`artifact_state`) | The index — yes, by scanning the files. The rest — no |
| Redis | The sign-in rate limit, locks, presence | Transient by design |
| Asset store (local disk or S3) | Uploaded images and attachments, addressed by content hash | No |

Rate limits (sign-in, public-site downloads, public Folio AI questions, demo
`/mcp` and OAuth caps, and anonymous capability routes) use Redis when
available; without Redis they fall back to PostgreSQL (`cluster_rate_limits`)
in cluster modes and to in-process memory in single-instance (`off`) mode. The
host-to-public-site mapping is cached per process for up to 10 s
(`server/publicSites.ts`); cross-pod invalidation is deferred to stage 4.

### Pages and files

| Kind | File | Notes |
|---|---|---|
| Document | `*.md` | Title is the first `#` heading. Front matter holds Folio's own keys (`id`, `order`, `status`, `icon`, `cover`); keys written by other tools are kept as they are. A space bound to a folder of a repository writes no `id` at all (see "Spaces inside a product repository") |
| Whiteboard | `*.excalidraw.svg` | An SVG with the editable scene embedded |
| Data table | `*.table.md` | Schema and views in front matter (table or optional `kanban` layout grouped by a `status` or single `select` column, omitted when unused), rows as a GFM table |
| Form | `*.form.md` | Paired one to one with a data table |
| PDF | `*.pdf` | View only. Never written to by Folio |
| Office | `*.docx`, `*.xlsx`, `*.pptx` | View only, rendered in the browser |
| Artifact | `<name>.artifact/` (a folder) | Replaced as a whole, never edited in Folio. One page, however many files are inside |

A page with children takes one of two shapes: `X/index.md`, or `X.md` with a
folder `X/` next to it. Every operation that moves, renames, deletes or
restores a page has to handle both.

**Replacing a file page.** A PDF or Office page can be given a new file
(`server/filePages.ts`). The page id never changes, so everything keyed by it
(access rules, shares, stars, the URL) carries over; only the bytes and, if the
extension differs, the last part of the path change.

- `POST /api/pages/:id/file` takes one multipart `file`, runs the same name and
  magic-byte checks as the upload that creates a file page, needs the editor
  role and a write scope, and is not reachable through share links. Any of the
  four types may replace any other (pdf to pptx and back). It answers with the
  page plus `previousSha`.
- Every replace is **its own Git commit**, and before it the pending changes of
  the space are committed with `commitNow` (the author is whoever the space
  would have credited, not the person replacing). Without that flush the
  version being replaced could still be uncommitted and "restore" would have
  nothing to restore.
- A **changed extension is two commits**: first a pure rename, with the links
  in other documents rewritten into the same commit (the machinery of "Change
  slug", `rewriteLinksAfterMove`), then a commit with the new content. The
  rename stays a pure rename so `git log --follow` keeps one history across
  it. Only a change of case (`.PDF` to `.pdf`) is not a change.
- `previousSha` is the newest commit touching the file after that flush, i.e.
  the version just replaced. It is what the Undo toast restores. It is `null`
  when the new file was byte for byte identical (nothing was committed), and
  the interface then says nothing changed instead of offering Undo.
- The index row is updated directly (size, mtime, `updated_at`). A rescan
  would skip a file whose mtime and size look unchanged, and two same-sized
  versions written in one clock tick would go unnoticed. File pages have no
  extracted text, so there is nothing to reindex; search stays by title.
- `GET /api/pages/:id/history/:sha/file` serves the bytes at a commit (viewer
  role; `?download=1` for a download). It follows renames, so an older
  revision is found under the name it had then. The response is immutable and
  cached. `GET /api/pages/:id/history/:sha` for a file page returns only the
  path, extension and size at that revision, never the bytes. MCP has no way to
  read the bytes either.
- Restore of a file page goes through the same replace path (message
  `files: restore <path> to <sha7>`), so it is one more commit and also puts
  the old extension back.

### Artifacts

An artifact (`kind: "artifact"`) is an interactive page made by an agent: a
Claude artifact, a Cursor canvas, any self-contained HTML. Code: `server/artifact/`
(routes, serving, import, manifest, state, signed tokens) and `web/src/artifact/`
(view, import dialog, host bridge); migration 051 adds the kind and the
`artifact_state` table.

- **One folder is one page.** `<slug>.artifact/` holds `index.html`, an optional
  `artifact.yaml` (type, entry, source, capabilities; every other top-level key is
  a page property, read and written by the Properties panel straight in the
  manifest), the original source and `assets/`. The scan indexes the folder as a
  single page and never walks into it: nothing inside is a page or a space file,
  and a `.md` inside is not a page. The id is pinned to the path in the index.
  Rename, move, copy and trash are operations on the whole folder. A folder with an
  `index.html` and no manifest is still an artifact (no files are added to someone
  else's repository).
- **The frame is the security boundary.** The page is an iframe with `sandbox`
  and without `allow-same-origin`, so its origin is opaque: no cookies, no Folio
  API. `GET /art/<token>/<path>` is registered outside the session scope; the
  HMAC token (page, reader, 12 hours) is the whole credential and is minted into
  the page payload only for people who may read the page (session, share link,
  public site). Every response carries a `sandbox` Content-Security-Policy and
  the CDN allowlist; `connect-src` is `'self'` plus those CDNs, so an artifact
  cannot call other hosts. `ARTIFACTS_ORIGIN` (optional, not wired into the
  Compose files) moves the frames to a separate origin. Never add
  `allow-same-origin`, and never serve bundle files from a route that reads the
  session.
- **The host bridge** is inlined into the entry page: `window.storage` in the
  Claude artifact shape, a synchronous `localStorage` polyfill backed by memory
  (the browser forbids the real one in an opaque origin), and a `window.claude`
  stub that rejects. All traffic is `postMessage` to the parent, which checks
  `event.source`. The parent keeps the state: in the database for a signed-in
  reader (personal and shared), in the browser's `localStorage` for a guest
  (shared is read only).
- **Import** (`server/artifact/import.ts`): link, file or pasted HTML in the web
  app; `publish_artifact` over MCP. A link is downloaded only if it is a direct
  `https` file: http(s) only, private, loopback and link-local addresses refused
  after resolving, three redirects with the same check, 15 s, 20 MB. Share links
  of claude.ai, claude.site and Cursor are never fetched. ZIPs refuse `..`,
  absolute paths and symlinks and are capped at 500 files and 50 MB unpacked.
  Replacing keeps the id, properties, title and icon.
- Folio does not compile JSX or TSX. That is deliberate for now: agents build the
  page, Folio shows it.

### Page templates

- A template is any page under `_templates/` of a space (routes in
  `server/routes.ts`, placeholders in `server/templateVars.ts`, starters in
  `server/starterTemplates.ts`). There is no separate
  storage: creating from a template reuses the page copy machinery (the one
  behind duplicate and import), so subpages, properties, icon and asset links
  follow, and new page ids are minted for every copy.
- `POST /api/pages/from-template` takes `{templateId, space, parentPath, title?}`;
  `POST /api/pages/:id/make-template` takes `{title?, description?,
  includeChildren}` (`includeChildren` defaults to true) and is refused for the
  space root; `POST /api/spaces/:space/templates` takes `{title, description?}`
  and creates a blank document template. `GET /api/spaces/:space/templates`
  items carry `description`. The description is the template's property
  `template-description`: the picker shows it as a second line, the sidebar as a
  tooltip, and from-template drops it from the new page. In the web app both
  "Make template" and the Templates "+" (and the picker's empty-state button)
  open one dialog; it stays open and undismissable while the request runs. In documents `{{date}}`, `{{author}}` and
  `{{title}}` are substituted; unknown `{{…}}` are left alone.
- `_templates/` is excluded in one place per consumer: the page tree, graph,
  tags, bases, search of the tree and `publicReadablePageIds`. The sidebar
  "Templates" section is the only place that lists them.
- A new empty space gets three starter templates written from the server i18n
  bundles in the creator's language; a space cloned from Git gets none.

### Journal (daily notes)

- Per-space setting, off by default: `spaces.journal_folder` (NULL = off) and
  `spaces.journal_template` (id of a page under `_templates/`, NULL = built-in
  content `# YYYY-MM-DD`), migration 072. Changed by `PATCH
  /api/spaces/:space/journal-settings` (space admin, cookie session only,
  audited as `space.journal_settings`); `SpaceInfo.journal` carries it to every
  member (the sidebar needs it). The folder is validated in
  `server/journal.ts` (`normalizeJournalFolder`): relative, no `..`, no dot
  folder (so not `.agent`), not under `_templates/`. The template must belong
  to the space; a template that was deleted later is ignored (built-in
  content). The trash snapshot of a space carries both columns and restore
  writes them back (`restoreJournal`, a separate `UPDATE` after the space row
  is inserted).
- The day page is `<folder>/YYYY-MM-DD.md`, H1 = the date. Both the built-in
  content and a template go through `storage.createPage` with `fileStem` = the
  date and `exactName`: the file has exactly that name or the call fails with
  409, never `-2` (`.mdx` in a folder of `.mdx` pages; the lookup accepts
  both). A template contributes only its own document body (placeholders
  filled, its H1 replaced by the date; a folder template's index page counts,
  its subpages and properties are not copied), so a day is always one file; a
  template the caller cannot read, or one deleted since, gives the built-in
  content. The template must be a `doc` page of the space.
- The folder must be one the scan indexes: no `assets` segment (the scan keeps
  it for attachments), not under the space's `scan_ignore` entries, no dot
  folder, at most 240 bytes per segment; `ensureDay` re-checks it (the ignore
  list can change later) and removes a file the scan did not pick up.
- A day whose page is in the trash answers 409 "restore it from the trash"
  (translated by `errors.journalDayInTrash` on the client): a new page would
  make the later restore land as `…-restored.md`, out of the journal.
- Review mode: a proposal for a day that got a page meanwhile is accepted by
  appending its text to that page (`proposals.applyAccepted` via
  `journalDayAt`), never as `<date>-2.md`.
- The built-in assistant's run body carries the user's local date
  (`localDate`); it is written into the runtime context so the model passes
  it as `date` to `journal_day`, whose own default stays the UTC day.
- `ensureDay` (`server/journal.ts`) is get-or-create, serialized per
  (space, date) inside the process; the two storage creators take the space
  lock themselves and that lock is not re-entrant, so it cannot also wrap the
  lookup. Two clients opening the same day get the same page and exactly one
  `created: true`. The date comes from the client (its local day) and is only
  checked to be a real calendar date; the MCP tool defaults to the UTC day.
- REST: `GET /api/spaces/:space/journal?from=&to=` (viewer, at most 400 days,
  only pages the caller may read), `POST /api/spaces/:space/journal/:date`
  (editor, write scope). Both answer 400 while the journal is off. In a review
  space an API token cannot POST (the review guard refuses every token write
  that is not exempt); MCP `journal_day` proposes the page through
  `proposals.submitProposal`, the same as `create_page`
  (`REVIEW_QUEUED_TOOL_NAMES`).
- Web: `web/src/app/journal/` (`JournalButton` = Today + calendar popover,
  `JournalCalendar`, `dates.ts`), `JournalSettingsDialog` in the sidebar folder.
  A viewer's Today opens an existing page and never creates one.

### Side-by-side comparison view

- `/compare?items=<id>,<id>@<sha>,…` (`web/src/app/compare/`): up to five
  columns, each a page as it is now (a live column) or one of its commits (a
  version column). The list a reader collects lives in the browser
  (`localStorage`), the address carries only page ids and commits: no titles, no
  text. Whoever opens a link fetches every column with their own rights, so a
  column they cannot open shows a notice and the rest still work; a link never
  grants access. `parseCompareParam` drops garbage and duplicates and cuts
  extras, so a hand-edited or stale link still opens.
- A live column is the ordinary page content, with the same editor and the same
  collaboration connection as the page route, not a second implementation. A
  version column is read-only (`VersionBody`): a document is rendered, a table or
  base shows its file text, a board or a file is a preview.
- "Highlight changes" diffs each version column against the leftmost column,
  block by block (`compareDiff.ts` over `shared/lineDiff.ts`); text that is new
  or changed is green, text that is gone is red and struck through, placed where
  it used to be. It is capped for very large pages and only marks version
  columns. "Compare side by side" is offered to viewers too, and not for a page that
  exists only on the device (offline).

### Real-time collaboration

One Yjs document per open page, in a room named by the page id, over
`/collab`. Documents, data tables and whiteboards all use it. The server
loads the file into the document when the room opens, writes it back to the
file about 800 ms after a change, and stores a snapshot in PostgreSQL.

Viewers get a connection whose updates the server discards, and a page the
person may only view (page access) opens read-only instead of in an editor
whose typing would be dropped. A write made by an agent goes through the live
document when the room is open, so it appears in every open tab at once.

**Data-table row order is `$rank`.** Each row's `Y.Map` in a table room
carries a fractional key under `$rank` (`shared/tables/rank.ts`, used by both
`server/collab.ts` and `web/src/tables/collab/ydoc.ts`); every reader sorts by
`canonicalRowOrder` (ranked rows by key, then id, then array position;
unranked rows last, in array order). The file keeps only the resulting line
order, so `.table.md` is unchanged. A move (`rows:move` with a `before`/`after`
anchor or `start`/`end`, REST `move`, MCP `folio_table_move_row`) writes the
moved row's `$rank` and nothing else; a key made by a move or an insert ends in
a suffix from the doc's `clientID` and a per-doc sequence, so concurrent drops
into one gap never tie. Backfill of unranked rows, a tie in the target gap and
a gap past 256 characters are handled first, in a separate transaction under
`TABLE_RANK_INIT_ORIGIN` (browser) or at the start of `editTableDoc` (server),
so Undo reverts only the user's move. An outside edit of the file is applied
with `reconcileRowRanks` (longest run of rows already in order keeps its keys;
keys over 64 characters are not kept), never by deleting and reinserting rows.
A room opened from a snapshot older than `$rank` ranks its rows in their
current order and stores the snapshot once (same file, no rewrite). Valid keys
are never rewritten on open: an open tab's Undo still points at them. Table
sockets carry `tableOrder=rank`; one without it (a tab from before this) is
admitted read-only on the server, with no editor recorded, so any edits made in
it are dropped until it reloads.

**Typed text must reach the server, and the browser must know it did.**

- *Editor to document.* `web/src/editor/collab-sync.ts` replaces
  y-codemirror's sync plugin. It never throws, compares the editor with the
  `Y.Text` after every change and repairs any difference, and hands the
  `Y.Text` whatever only the editor had when the view goes away. CodeMirror
  switches a plugin off for good when it throws once; an earlier plugin did
  exactly that and left text on screen that the document never saw.
- *Local copy.* The page's IndexedDB copy is reopened and rewritten in full
  when its connection breaks (another tab may delete it). It is deleted only
  after the server has acknowledged the edits: `web/src/app/collabAck.ts` reads
  the server's state vector from its sync replies and counts a doc as saved when
  that vector covers it, never on y-websocket's `synced` flag. Only this tab's
  own updates count, including what the doc already held when tracking began;
  pure deletes are invisible in state vectors, so a fresh sync step 1 after them
  confirms them. Unconfirmed edits turn the header badge into "Not saved" and
  `beforeunload` asks before the tab closes.
- *Server.* A room saves a document or a data table in three steps
  (`persistInOrder` in `collab.ts`): the snapshot with the hash of the file it
  is about to write (`ydoc_state.pending_file_sha256`, migration 074), the file,
  then the marker (`file_body_sha256` takes the pending hash). On open, a file
  whose hash equals the marker or the pending hash is the room's own write, so a
  differing snapshot is newer and wins; any other file is an outside edit and
  wins (a document by a whole-body replace with a backup, a table reconciled by
  key; with neither hash, the file wins). The hash of a document excludes its
  frontmatter; the hash of a table is that of `serializeTableFile` after a
  parse, so order, icon and properties written outside the room do not count,
  and a table whose canonical form does not parse back gets no hash. A failed
  snapshot step writes no file and the save is retried with backoff (up to 8
  times, then on the next edit or the close) while the room is open; only the
  final save of a closing room and the shutdown flush write the file anyway.
  A final save that could not store its snapshot, or could not even look the
  page up (the database is down), keeps the room state in memory (`unstoredStates`)
  together with the hashes of the file as the room knew it (`roomFileHashes`:
  read on open, or written by its last save). A reopen in the same process
  resumes it when the file still hashes to one of them (the kept state is
  newer, and the file is rewritten); any other file is an outside edit and wins,
  with the room text in the backup. A timer (`retryKeptStates`, growing pause,
  10 rounds) opens such a page the way a connection would and closes it again,
  which saves the state once the database is back; after the last round the
  state stays in memory for the next open. A database failure after the file's
  rename is a `FileWrittenError`: the next save, or the next open, promotes the
  written hash and redoes the index update (title, search text). A snapshot
  that cannot be loaded fails the open instead of seeding from the file, and a
  room whose open failed is dropped from the registry, its connections closed
  (`dropUnboundRoom`). A table whose file does not parse is not written over,
  but its room state is stored (no pending hash, marker untouched).
  A reopen, a direct edit (`editDocBody`, table patches, internal readers via
  `roomSettled`) and a git sync wait for the closing room's final save, at most
  15 s (`closingRoomSaved`): after that the room is marked superseded (its
  save skips the file and the kept state after any await), the kept state is
  replaced by the room's (a superset), a reopen
  resumes it, a direct edit answers 503 `page_saving` with `Retry-After` (the
  web client does not retry it), and `settleRoomsForSync` fails the sync (status
  error, retried later). Shutdown waits for closing rooms and retries kept
  states once (10 s). A room's last save writes its file from the entry cached
  at open when the page lookup fails. Boards obey the pause like pages. The pool
  has a statement timeout (60 s, `DB_STATEMENT_TIMEOUT_MS`, 0 turns it off); the
  migration runner lifts it for its own connection, and deleting a space raises
  it for its one cascading statement. Taking the version from Git
  (`resetSpaceToRemote`) flushes every room, closing ones included, then pauses
  the saves of the space (`withSpaceSavesPaused`), and so does the fetch and merge
  of a sync (`performSync`): a live room's save is refused and retried after; a
  room that closes during the pause stores only its snapshot (no pending hash,
  no file), so its next open finds the reset or merged file matching none of its
  hashes, takes it as an outside edit, and keeps the room text in the backup.
  A room opening on a page whose room closed during the pause resumes that
  room's state (`takeKeptState`) and takes the file as not yet adopted, so the
  merge reaches it by the ordinary reconcile (applied once per room, in two
  passes); `saveClosedRooms` registers its saves as closing rooms. A closed room
  is a destroyed `Y.Doc` that still takes updates and encodes its state: true of
  yjs 13.6.x, pinned by a sentinel test in `persistOrderReview.test.ts`; check it
  on a yjs upgrade. A sync commits local edits before it fetches, so a failed
  fetch leaves them in the history. A room's last save by the entry remembered
  from its last successful save verifies the file's front matter id first.
  An open room a sync merge could not be applied to (a failing `git show`) is held
  back (`markRoomUnmerged`): its text goes to `page_text_backups`, its saves
  store the snapshot only, never the file or the marker, until the merge is
  applied from the file on disk (`reapplyUnmerged`, at its next save and at the
  start of the next sync), and the sync ends with status error meanwhile.
  A room never runs two saves at once
  (`createDebouncedWriter`). A kept state whose page is gone goes to
  `page_text_backups` with a log line; a board whose save is refused drops its
  kept state (logged). Kept states, the registry of rooms and the bounded waits
  are per process: with several replicas (#39) two processes can hold different
  states of one page, which this layer does not reconcile.
  Boards use the same two hashes in another order (`persistBoardDoc`): the file,
  then `noteActivity`, then the snapshot with the file's hash as its marker. The
  hash covers the scene embedded in the SVG, not the title, icon or order in its
  header. A write that fails stores the snapshot with that hash in
  `pending_file_sha256`; so does a write whose `pages_index` update fails, and
  the next save or the next open redoes that update. On open
  (`bindBoardState`), a file that matches either hash is the room's own and the
  snapshot wins; a file changed outside is merged in: elements by version,
  board fields from the file. Files
  are written atomically (temporary file, then rename; `server/atomicWrite.ts`,
  also used for boards and the local asset store); the temporary files are
  excluded from every `git add -A` and orphans are removed by a scan. A live
  room never holds `\r`: CRLF and CR become LF wherever text enters a `Y.Text`.
  `collab.changeDocBody` is the only write path for a body from REST or MCP. It
  takes the new text or a synchronous transform of the current one. `edit_page`
  works its edits out on a snapshot (`PageEditor`), and `writePageEdits` only moves
  the finished splices onto the current text: never parse inside a `BodyTransform`,
  it blocks the server. `getLiveText` is undefined while a room loads; fall back to
  the file, never to an empty text.
  Before the server replaces all of a live room's text (a file changed while
  closed, a REST or MCP body write, "Take the version from Git") the old text
  goes to `page_text_backups` (migration 035, no foreign key on purpose, so a
  backup outlives its page; pruned by age at boot and daily).

**Whiteboard reactions** (`web/src/diagrams/reactionsModel.ts`,
`BoardReactions.tsx`) live in a dedicated root of the board's `Y.Doc`,
`reactions: Y.Map`, one key per reaction: `<elementId>|<emoji>|<userId>`.
Adding is a `set`, removing a `delete`; because each triple owns its key, two
people reacting to one shape at once both survive the merge. The scene is never
touched, so a reaction is neither a scene edit nor an undo step. The map
travels over the same socket as the scene, is cached offline with the doc and
is persisted by the room snapshot, which encodes every root of the doc. It is
not written to the SVG file. The add button is not a hover affordance: it shows
only for exactly one selected reactable element (`reactionTarget` in
`reactionsModel.ts`; a bound label stands for its container), in Edit mode, with
the selection tool and no gesture in progress (drag, resize, rotate, text
editing, drawing), at the lower right corner of the selection frame, and the
palette closes when the selection goes. `BoardCanvas` passes
`canReact = canWrite && isEditingNow`: in View mode and for a read-only viewer
the chips are shown but inert, and there is no add or remove.

**Double-click into a shape** (`web/src/diagrams/boardDblclickText.ts`).
Excalidraw binds a double-click's text to an empty, unfilled shape only near
its centre or outline. A capture-phase `dblclick` listener on the board host
asks `containerForDblclickText` for the topmost empty rectangle, ellipse or
diamond under the point (arrows, lines and frames skipped) and opens that
shape's text through the same sole-selection + Enter path as a new sticky note
(`boardStickyEdit.ts`); anything else, and Alt, Ctrl or Cmd, goes to Excalidraw.

Other people's carets and selections are drawn by Folio's own plugin,
`web/src/editor/remote-selections.ts`, swapped in for the one that ships with
`y-codemirror.next` (same awareness `cursor` field and relative positions, so
old and new clients see each other). It emits one mark per selection, with the
colour in a CSS variable, and no line decorations. The presence fade in
`editor.css` dims the selection background and the caret after a peer has been
idle for a few seconds; it must only ever touch those. Building the
decorations never throws: positions are mapped from the `\r\n` text of the
`Y.Text`, clamped and sorted, a failure keeps the previous set, and a caret that
would fall inside an atomic range (a replaced list marker, a widget) is moved
to its edge. It is presentation only and writes nothing to the document.

The sidebar tree has its own signal. Database triggers on the page tables
publish through PostgreSQL `LISTEN`/`NOTIFY`; the server listens on a
dedicated connection and sends `{type:'tree', space, v}` over the per-user
`/events` socket, only to sessions that can read that space. The client
answers by invalidating its tree query, with a little jitter. Signals are
coalesced, so a burst of changes costs a few refreshes, but the last change
of a burst always shows within a second or two.

### Inline syntax and the editor

The editor has three parsers for the same text, and an inline construct has to
exist in each: the Lezer grammar of the editor (`web/src/editor/*-syntax.ts`),
the remark/micromark pipeline of Reading (`web/src/markdown/pipeline.ts`), and
the server's export and import code (`server/export/`, `server/confluenceImport.ts`).
Plain TypeScript with no DOM lives in `shared/` so both sides import it.

- **The H1 title is edited, not refreshed.** The repair that gives a legacy
  page its H1 back (`pageTitleRepair` in `editor/protected-title.ts`, run from
  `editor/index.tsx`) fills an empty `# ` only when the page is opened; a later
  `title` (a refetch) only gives back an H1 that is missing altogether. An empty
  `# ` in an open page is somebody retyping the title, in this tab or another,
  and the refetched title must never be written under that caret — not on
  blur either: a tab switch mid-retype did exactly that. The repair is one
  insertion, never delete-and-reinsert, so concurrent typing and the Yjs undo
  stack keep their positions; it is not tracked by the UndoManager. A title that auto-renames the file
  changes the page path, so the editor's services facet is reconfigured in a
  compartment; the CodeMirror view, caret and focus are not rebuilt. Replacing
  the whole document on a page that held only its title (`# Title`) is a title
  edit: the marker comes back and the typed line becomes the title, not a
  paragraph under the old one (`protected-title.ts`, `isTitleOnlyDocument`).
  Typing in front of the marker only shifts it right; the guard moves that same
  marker back to the start and deletes the shifted one, so the typed text joins
  the title instead of the line gaining a second `#`. Erasing the blank after
  `#` restores the blank (`protectPageTitle`'s repair). A key typed over a
  selection of the whole page is applied from `beforeinput` rather than by the
  browser (Chrome left an empty line behind: `# New page\n\nH\nello`), and a
  composition (IME) over the whole page, or in front of the marker, first has
  its selection moved by a `compositionstart` observer, because the guard
  rewriting text around a running composition doubled its first character.
  The properties block sits on the next line, before it, never on the H1's
  line break: there CodeMirror read a keystroke in the title back without the
  break, the H1 guard took it for a replacement of the rest of the page and
  dropped it, and the title could not be typed into (`title-slot.ts`).
- **Backspace and Delete next to a table or a rule** never glue text onto the
  table's last row or put it above a `---`; Clear formatting turns a whole
  heading or quote into a paragraph and unlinks links; marker runs of four or
  more asterisks are repaired by Bold, Italic and Clear formatting. Pasted
  ChatGPT HTML is converted to tight lists, fenced code, one bold pair and
  minimal escapes; a block paste on an empty line keeps one blank line on each
  side.
- **How a page opens.** Every ordinary entry — the tree, a link, a bookmark,
  a reload, a duplicate, a copy — opens in Reading. A document the person
  created with «+» (sidebar, tree row) or from a template opens in the mode
  their space asks for: `spaces.new_page_mode` (migration 071; NULL follows the
  instance default, env `FOLIO_NEW_PAGE_MODE`, `reading` when unset or
  invalid), reported as `SpaceInfo.newPageModeOverride` and the effective
  `SpaceInfo.newPageMode` (`server/newPageMode.ts`; instance value also in
  `/api/config`). With `live` or `source` the call site passes router state
  `{startEditing, mode, selectTitle}` (`web/src/app/routes/newPage.ts`,
  `useNewPageOpenState`, read once by `PageContent`, wiped from the history
  entry — never the address, so a reload opens Reading), and `PageEditor`
  focuses the view and selects the title text after `# ` once the document has
  synced (`selectNewPageTitle` in `protected-title.ts`; never in front of the
  marker). Must not widen: the agent section, the new-template dialog, the
  welcome wizard (always Live edit, no selection), duplicate and copy-to pass
  no mode (`newPage.callSites.test.ts`); pages made by agents, MCP and import
  never go through the web client. The setting is part of a space's trash
  snapshot and restored with it.
- **Status tag**, `:status[Done]{color=green}`: a remark text directive.
  `shared/status.ts` holds the palette (grey, blue, green, yellow, red,
  purple; anything else is grey), the label escaping and the parser of the
  attributes. Reading renders `span.folio-status.folio-status--<colour>`; Live
  edit shows an atomic badge widget with a popover (`status-widget.ts`). The
  label is stored as typed; capitals come from CSS, so search, export and copy
  keep the original characters. Search indexes the label and strips the syntax
  (`stripStatusDirectives`), so the colour is never a search hit. PDF and DOCX
  take the colours from `STATUS_PALETTE`, which is kept equal to
  `web/src/markdown/status.css` by hand. A Confluence status macro (rendered
  lozenge or storage-format macro) becomes the tag; inside a table that has to
  stay raw HTML, the styled span is kept, and Reading renders it identically.
- **Underline**, `++text++`: a delimiter pair resolved like `~~`. The Lezer
  rule is `web/src/editor/underline-syntax.ts`, the Reading/export rule is a
  micromark extension in `shared/underline.ts`; the two copies must stay in
  step. Exactly two plus signs, with the same left/right flanking rules as GFM
  strike-through, so `C++`, `a + b` and `+++` stay text. It renders as `<ins>`.
  `<ins>` and `<u>` written as raw HTML on old pages are still read and shown
  underlined. `underline-migrate.ts` is a pure function that rewrites such
  pairs as `++` (un-crossing `<ins>**x</ins>**` into `**++x++**`), converting
  a pair only if the result really parses and counting the ones it left;
  nothing in the application calls it, and nothing runs it by itself.
- **Copy and cut** in Live edit (`copy-markdown.ts`, `copy-html.ts`): the
  selection is mapped back to source through the syntax tree. Every inline
  construct the selection cuts into contributes whatever part of its opening
  and closing marker the selection does not already contain; block prefixes
  (`## `, `- `, `> `) come along only when the selection covers the start of a
  line. The clipboard gets `text/plain` (that Markdown) and `text/html` (the
  rendered result). Adding an inline form to the grammar means adding a line
  to the table of layers in `copy-markdown.ts` and a test. Pasting HTML from
  Folio or from Reading goes through `html-paste.ts`, which turns highlight,
  status tags and strike-through back into their Markdown.
- **Lists** in Live edit are drawn like Reading: a bullet widget replaces the
  marker (disc, circle, square by depth), nested items indent per level with a
  hanging indent, numbers stay real text, task items show the checkbox. In
  Reading, markers hang in a gutter outside the item.
- **Table cells** have a flat inline tokenizer of their own
  (`gfm-table.ts`); it now builds a nested tree, so a cell draws bold inside
  underline, highlight inside bold and a status tag, and reading a rich cell
  back keeps underline and highlight.
  In Reading and Live edit, each ordered list in a cell starts at its first
  written number. Saving a cell edit keeps that start and numbers subsequent
  items consecutively at the same nesting depth.

### Git synchronization

Edits reach the file immediately. The commit is made after about 90 seconds of
quiet in the space, with the last editor as its author. Spaces with a remote
fetch every three minutes and before each push; divergence is merged, and a
conflict leaves the markers in the text and marks the space until they are
gone. "Take the version from Git" resets a space to the remote branch after
saving the current state into a backup branch.

Git credentials (`server/git.ts` `remoteAuthEnv`, `server/gitCredentials.ts`):
per-space tokens live in individual `0600` files under
`data/system/git-credentials/<sha256-of-space>.json` so pods owning different
spaces never race on one shared file. On startup (under `withBootLock` in `off`
and non-superseded `active-active`, or during `hot-standby` leader acquisition),
`migrateLegacyGitCredentials` performs a one-way split of any legacy
`data/system/git-credentials.json` into per-space files and deletes the legacy
file (back up `data/system` before upgrading if rolling back to an older build
is needed). Authenticated operations (clone, fetch, push, the push-token check,
probes with a token) run with `credential.helper` reset and
`http.followRedirects=false`, both set through `GIT_CONFIG_COUNT/KEY_n/VALUE_n`
entries appended after any the environment already has (in `off` mode,
`cleanGitEnv` preserves operator proxy, `XDG_CONFIG_HOME`, `SSH_AUTH_SOCK`,
`HOME`, and non-secret `GIT_*` variables while stripping Folio/DB/API secrets;
cluster modes isolate Git strictly). The generated askpass helper answers only for the host
of the repository: `FOLIO_ASKPASS_HOST` when the URL is known up front (clone,
probes), otherwise the host of the clone's `remote.origin.url`; a prompt naming
another host gets an empty answer. So a remote that answers 302 to another host
never receives the token, and a repository that moved on the same host fails
with git's redirect error until its URL is updated. Repository URLs never carry
credentials in what Folio shows: `redactUrlUserinfo` (`shared/redactUrl.ts`)
strips the userinfo of http(s) URLs from `SpaceInfo.git.repoUrl` and from
`GitError` messages (so also from `last_error` and logs). A NEW URL with a
username or password is refused with 400 in create-from-repo, `connect-git`
and the branch/tree probes (the token goes in the token field). A stored
`repo_url` that already has userinfo is left as it is and keeps syncing, since
git reads the URL from the stored value and the clone's `origin`.

### Spaces inside a product repository

A space can be bound to a folder of a repository (a root path such as
`docs/`), so documentation lives next to the code and other tools keep reading
the same files.

- **Foreign front matter survives.** `server/frontmatter.ts` merges only
  Folio's keys (`id`, `order`, `status`, `icon`, `cover`) into an existing
  block, line by line. Keys from Docusaurus, MkDocs, Hugo or Jekyll, comments,
  lists, quoting and line endings stay byte for byte. After the merge the block
  is parsed again and only Folio's keys may differ; if anything else moved,
  the block is rewritten from the parsed data without losing a key. A block
  that cannot be parsed is not touched.
- **A file the scan rewrites** (an id stamped into a document or a board that
  had none) is indexed with its post-write mtime and size, so the next boot
  skips it; `updatedAt` still comes from the mtime before the stamp, because
  stamping an id is not an edit. The scan reports `idsStamped`; at boot and
  when a space is created from a repository, Folio commits those stamps at
  once as `Folio <folio@instance>` (`folio: stamp page ids (N pages)`, under
  the space lock, not pushed) instead of leaving them for the next quiet
  commit to credit to whoever edited last.
- **Light footprint.** A space with a root path (`isLightFootprintSpace`)
  never gets an `id` written into its files, neither on a scan nor on create
  or save. The id lives in the index, found again through the mechanism that
  file pages already use (a claim, the same path, an access rule that waits at
  that path, an orphan of the same size, else a deterministic id from the path),
  and move, rename, copy, duplicate and restore from the trash all pass their
  claims on. The space's `.folio` file is
  a dotfile inside the folder, `<rootPath>/.<slug>.folio`. A space that already
  has ids in its files or a `<slug>.folio` in the repository root keeps
  working as it did, without a migration. A space without a root path writes
  its `id` as before.
- **Images in the repository.** A per-space setting (space menu, "Image
  storage"; `PUT /api/spaces/:space/asset-mode`, audited as `space.asset_mode`)
  sends new pasted images to `assets/` under the content root and links them
  with a relative path (`assetLinkTarget` in `uploads.ts`), so GitHub shows
  them. The bytes go to a temporary file that is hard-linked under the first
  free name (`writeFileAtomicExclusive`), so two uploads of one name, even from
  two processes, get two files and never a half-written one.
- **Moving a page keeps links working.** `collab.movePage` (and its undo)
  recalculates the relative links of the moved pages and rewrites the links to
  them from other pages, all in one commit (`docs: move <old> -> <new>`).
  Only `[text](path)` links and images are rewritten. A scan indexes links
  after the whole walk, so a link to a page that sorts later is not stored as
  broken.

### Git providers

- **Connect with GitHub** (`server/auth/githubConnect.ts`). A signed-in person
  links a github.com account in "Git access" through a GitHub OAuth App instead
  of pasting a token. It is not a sign-in method: `GET
  /api/auth/github-connect/start|callback` need the cookie session. State,
  PKCE (S256), the user id and the return path travel in a cookie sealed with
  `FOLIO_SECRET` (AES-GCM); the scope is `repo`; the token is saved as the
  person's git credential for github.com (migration 036 adds `source`, `pat` or
  `oauth`, and `account_login`), replacing a token saved earlier. `GET
  /api/config` reports `githubOAuth` only when both keys and `FOLIO_SECRET`
  are set and demo mode is off. GitHub Enterprise still uses tokens.
- **Repository lists** in the "create space" dialog follow the provider's
  pagination (never leaving the original host), failures come back typed
  (invalid token, rate limit, SAML single sign-on, forbidden, unreachable), and
  a space created without a branch asks the remote for its real default branch.
- The request log drops the query string of the Google and GitHub callbacks
  (a one-time code) and the guest token of a public-site conversation
  (`server/logRedaction.ts`).

### Clustering (hot standby and active/active)

Off by default (`FOLIO_CLUSTER_MODE=off`): single-instance behaviour is
unchanged apart from the two probes `/healthz` and `/readyz`, startup cleanup
of interrupted `creating`/`deleting` space rows, the one-way split of legacy
`data/system/git-credentials.json` into per-space files, and secret-stripping
in `cleanGitEnv` (which still preserves operator proxy, SSH, `HOME`, and
non-secret `GIT_*` variables in `off` mode). Repository hooks, such as the Git
LFS `pre-push` hook, run in `off` mode and are disabled in both cluster modes.
Two cluster
modes run several pods against one PostgreSQL database and one POSIX
`ReadWriteMany` volume holding `data/`:

- **`hot-standby`** (#39, stage 2): one pod (the leader) owns every space and
  serves all traffic; standbys return `/readyz` `503` and take over on crash,
  `SIGTERM`, or rolling upgrade.
- **`active-active` (experimental)** (#39, stage 3): every ready pod serves
  traffic and lazily owns individual spaces in `space_owners`, relaying HTTP
  requests and `/collab` WebSockets to the owning pod over a dedicated mTLS and
  HMAC internal listener. Code: `server/cluster/` and `server/net/`.

| Setting | Default | Notes |
|---|---|---|
| `FOLIO_CLUSTER_MODE` | `off` | `off`, `hot-standby`, or `active-active`; invalid values stop boot |
| `FOLIO_CLUSTER_LEASE_TTL_MS` | `10000` | `3000..120000` |
| `FOLIO_CLUSTER_RENEW_INTERVAL_MS` | `3000` | `500..TTL/2` |
| `FOLIO_CLUSTER_LEASE_MARGIN_MS` | `1500` | `250..TTL - renew - 250`; pod fences itself this long before lease expiry |
| `FOLIO_CLUSTER_HANDOVER_TIMEOUT_MS` | `25000` | `2000..120000`; bound of the graceful drain |
| `FOLIO_CLUSTER_MOUNT_CHECK` | `enforce` | `enforce`, `warn`, or `off` |
| `FOLIO_CLUSTER_VERSION` | `package.json` version | override for upgrade tests |
| `FOLIO_SECRET` | required | at least 32 bytes in cluster modes; shared by all pods (HKDF fingerprint in `cluster_meta`). Rotating `FOLIO_SECRET` requires a full stop of all pods |
| `FOLIO_CLUSTER_INTERNAL_PORT` | `4872` | active-active internal mTLS listener port; must differ from `PORT` |
| `FOLIO_CLUSTER_INTERNAL_BIND` | `0.0.0.0` | active-active internal bind address |
| `FOLIO_CLUSTER_ADVERTISE_ADDR` | required in active-active | `host:port` or `[ipv6]:port` reachable by peers; loopback rejected unless `FOLIO_CLUSTER_ALLOW_LOOPBACK_ADDR=1` |
| `FOLIO_CLUSTER_MTLS_CA` | required in active-active | PEM CA bundle path verifying peer leaf certificates |
| `FOLIO_CLUSTER_MTLS_CERT` | required in active-active | PEM leaf certificate path with both `serverAuth` and `clientAuth` EKUs |
| `FOLIO_CLUSTER_MTLS_KEY` | required in active-active | PEM private key matching the leaf certificate |
| `PUBLIC_URL` | required in active-active | valid `http://` or `https://` public URL |
| `TRUST_PROXY` | required in active-active | explicit comma-separated IP/CIDR list; keywords and `/0` are refused |
| `FOLIO_CLUSTER_INTERNAL_ALLOWLIST` | empty | comma-separated hosts, IPs, or CIDRs allowed by outbound SSRF/Git guards |
| `FOLIO_CLUSTER_ALLOW_GIT_SSH` | `0` | set `1` to allow `ssh://` and SCP Git remotes (pinned to validated IP via `HostName`) |
| `FOLIO_CLUSTER_TRUST_OPERATOR_PROXY_DNS` | `0` | set `1` to let the operator HTTP(S) proxy resolve names for Git and for fetchers that may use the allowlist or reach private addresses; strictly public scopes are always checked locally |
| `FOLIO_CLUSTER_PDF_MAX_CONCURRENT` | `2` | `1..32`; caps concurrent Chromium PDF exports cluster-wide via PostgreSQL advisory lock slots (max 1 local render per pod) |
| `EXPORT_PDF_SLOT_WAIT_MS` | `30000` | cluster modes: how long a PDF export, or a picture of a DOCX export, waits for a render slot before the export answers `503` with `Retry-After`; a value that is not a positive number means `30000` |

`EXPORT_ALLOW_REMOTE_ASSETS` is refused at boot in both `hot-standby` and
`active-active`. Mixing `hot-standby` and `active-active` pods against the same
database is rejected symmetrically; stop all pods before switching cluster mode.

- **Lease (hot-standby).** One row, `cluster_instance_lease` (migration 078),
  names the leader and a monotonic `term`. It is claimed and renewed on a
  dedicated connection outside the pool (`newClusterLeaseClient`, 2 s timeouts),
  so a saturated pool never starves it. A local deadline on `performance.now()`
  (`sentAt + TTL - margin`) fences the pod even when that connection hangs.
  States: `starting`, `standby`, `acquiring`, `active`, `draining`, `outdated`,
  `fenced`. `isServing()` (HTTP and WebSocket gate) is true only when `active`;
  `getHeldLease()` (internal writes) also in `acquiring` and `draining`.
- **Per-space ownership (active-active).** Migration 085 extends `cluster_pods`
  (`cluster_mode`, `outdated`, `addr`, `cert_fp`, `prev_cert_fp`,
  `cert_rotated_at`), adds `space_owners` (one row per space with monotonic
  `term`), adds creation/deletion/conflict/scan/public-site-meta columns on
  `spaces`, nullable `pages_index.seo_*` columns (NULL fails closed as unlisted
  and `noindex` until a post-085 scan runs), `page_id_claims`, `audit_log`
  `client_ip`/`pod_id`, and five
  `UNLOGGED` operational tables (`cluster_rate_limits`, `cluster_print_tickets`,
  `cluster_import_jobs`, `cluster_space_import_progress`,
  `cluster_codex_logins`). Each pod renews its own heartbeat lease in
  `cluster_pods` on a dedicated connection and lazily claims unowned spaces via
  an 8-step deadlock-free PostgreSQL transaction (`server/cluster/spaceOwners.ts`),
  capped at 8 concurrent claims per pod.
- **Three fencing choke points.** Every repo filesystem mutation
  (`server/cluster/spaceFs.ts`), Git subprocess (`server/cluster/gitExec.ts`,
  running in its own process group through the pod-local loopback SSRF proxy
  `server/net/gitLoopbackProxy.ts`), and space-scoped PostgreSQL write
  (`server/cluster/spaceTx.ts`, holding `FOR SHARE` on `space_owners`) checks
  live ownership and term before touching state. In both cluster modes Git runs
  without the operator's global configuration, proxy variables and hooks, but
  keeps `GIT_SSL_CAINFO`, `GIT_SSL_CAPATH`, and the `safe.directory`,
  `http.sslCAInfo` and `http.sslCAPath` entries of `GIT_CONFIG_*` and of the
  global config file (`GIT_CONFIG_GLOBAL`, else the XDG file and
  `~/.gitconfig`; at most 256 KiB each, includes and subsections ignored). `log`, `show`, `merge`, `reset` and the other commands that
  fetch only in a partial clone count as remote operations only when a
  `remote.<name>.promisor` is set.
- **Outbound proxy.** With `NODE_USE_ENV_PROXY=1`, `server/net/ssrfGuard.ts`
  sends Git provider, OIDC, Confluence and assistant requests through
  `HTTP_PROXY`/`HTTPS_PROXY` (an `http://` proxy URL), except for `NO_PROXY`
  matches. In `off` mode, scopes that may reach private addresses leave name
  resolution to the proxy. In cluster modes the target is resolved and checked
  locally and the tunnel goes to that address.
  `FOLIO_CLUSTER_TRUST_OPERATOR_PROXY_DNS=1` hands name resolution to the proxy
  only for fetchers that may use the internal allowlist or reach private
  addresses. Strictly public scopes (`allowlist: false`, such as the `user` and
  `space` assistant endpoints) are always resolved and checked locally. OAuth
  client metadata documents and artifact links never use the proxy: Folio
  resolves them, accepts public addresses only and connects directly. A
  deployment whose only way out is the proxy therefore cannot register OAuth
  clients by metadata document (CIMD) or import artifacts by URL. Cloud
  metadata and link-local addresses are refused everywhere, as a target and as
  the proxy itself (for Git in cluster modes too). In cluster modes the cluster
  internal port is refused the same way on any address that is not public,
  allowlisted or not. The exception is a target whose name resolution is left to
  the proxy; there the proxy must filter egress itself. `ssrfGuard.ts` still
  looks such a name up and refuses it when a returned address is metadata,
  link-local or, in cluster modes, a non-public address on the internal port,
  but not because it is private. It then sends the proxy the host name, not the
  checked address, so the proxy does its own lookup and may get another answer.
  When the local lookup fails (`dns_error`), no target address is checked here.
  Git with `FOLIO_CLUSTER_TRUST_OPERATOR_PROXY_DNS=1` does no local lookup of a
  target it sends through the proxy. It refuses known metadata names, literal
  metadata and link-local addresses, and on the cluster internal port
  `localhost`, `*.localhost` and literal non-public addresses. It forwards every
  other name and literal address, private ones included, without reading
  `FOLIO_CLUSTER_INTERNAL_ALLOWLIST`. In all other cases, private and loopback
  addresses depend on the fetcher's policy and on that allowlist, and so do
  literal addresses in `ssrfGuard.ts` when the proxy resolves names.
- **Internal mTLS, HMAC, and relay.** Each active-active pod runs a dedicated
  internal HTTPS listener (`server/cluster/internalServer.ts`, `mtls.ts`,
  `internalAuth.ts`) that pins peer leaf cert SHA-256 fingerprints from
  `cluster_pods` (supporting zero-restart rotation with a 5-minute grace
  window) and verifies canonical HMAC-SHA256 signatures with a 60 s anti-replay
  nonce cache. Public-edge requests strip all internal headers before routing.
  Non-owner pods verify authentication and authorization before claiming or
  relaying (`server/cluster/routeConfig.ts`, `relay.ts`, `internalRpc.ts`),
  stream HTTP and `/collab` WebSockets to the space owner, and never leak `421
  Misdirected Request` to external callers. A peer that answers `421`, or `401`
  with `x-folio-internal-auth-error`, refused the request before running it, so
  a request with an empty or buffered body is replayed, whatever its method. A
  connection that drops after the request was sent may have run it: only `GET`,
  `HEAD`, `OPTIONS` and idempotent RPCs are tried again. A mutating one answers
  `503` if no response headers have been sent to the client yet; once they have,
  the client's connection is closed. The same goes for a mutating RPC that ends in `421` with the
  reason `space_ownership_lost`. Ordinary requests share a 64-socket keep-alive
  pool per peer. SSE and NDJSON streams, file and export downloads, large
  uploads and `/collab` use unpooled connections, and internal RPCs have a pool
  of their own. A request that waits too long for a socket fails with `503`.
  Shutdown cuts the relayed streams that are still open.
- **Anonymous capability routes** allow 120 requests per minute per address on
  each surface separately: files, artifacts, share links, forms, Teams cards and
  link previews (`capabilityRateBucket` in `server/cluster/routeConfig.ts`).
- **Teams card images** are signed with an HKDF key. URLs signed with the
  earlier `SHA-256` key are still accepted; they expire 30 days after signing.
- **Socket revocation recheck.** Open `/collab` (session, share, and anonymous
  public table sockets with read-only `makeSilentViewer`) and `/events` sockets
  are judged again on the pod that holds them. A relayed `/collab` socket ends on
  the space's owner, so `server/collabAccess.ts` covers it like a local one:
  every pod LISTENs for `folio_access_changed` (migration 082, `treeSignal.ts`)
  and asks again every 60 s for what no trigger sees, such as a session revoked
  on another pod. That check closes a `/collab` socket that may do less than it
  was given with `4403` (`ACCESS_CHANGED_CLOSE_CODE`), also when the reason is an
  ended session. `4401` (`SESSION_ENDED_CLOSE_CODE`) comes from
  `server/liveConnections.ts`, when the pod that holds the socket ends the
  session or disables the account itself, and from `/events`, which checks its
  sessions every 60 s. A page out of the index closes the sockets of public
  visitors; sessions and share links are judged where the page last was.
- **Fence** (`fencePod` / active-active pod fence): drops rooms (sockets
  detached first, so no save runs; `ydoc_state` is never written or deleted),
  `/events` sockets, assistant runs (their rows are guarded by `pod_id`), warm
  slots, Codex runs (the shutdown signal is re-armable), timers and caches,
  then re-registers under a new pod id once PostgreSQL answers. It never exits
  the process. A collab room's saves are bound to the lease generation it
  opened under, so a save stuck across a fence and a later re-election cannot
  write under the new term.
- **Acquisition** (`server/cluster/recovery.ts`): in `hot-standby`
  (`acquireAllSpaces`), runs before `/readyz` turns 200; in `active-active`
  (`acquireSingleSpace`), runs per space on claim. Reconciles dead-pod
  in-flight writes, interrupted deletes and trash restores, broken mounts,
  stale `.git` locks (moved to `<gitDir>/folio-stale-locks/`), interrupted
  merges, parked restricted files (`git.recoverHeld`), and scans the space. A
  PostgreSQL-only 7-step sweeper (`server/cluster/sweeper.ts`) and
  `reconcileAbandonedCreations` clean expired pod rows, dead `creating = true`
  reservations, and orphaned claims under a single-runner advisory lock. A
  reservation with `creating_dir_owned = false` never deletes a directory that
  has files; an empty one is removed with a non-recursive `rmdir`. Deleting a
  space keeps its `artifact_state`, `page_text_backups` and
  `page_change_history` rows, so a restore from the trash finds them.
- **Git sync of spaces nobody owns (active-active).** The periodic fetch runs
  on the owner. Every ready pod looks once a minute for up to 25 spaces with a
  Git remote and no live owner and acquires them (`acquireUnownedRemoteSpaces`),
  so pulls and pushes resume after a restart without anybody opening a page.
- **Version gate.** Each pod registers its migration count, highest migration
  and code version in `cluster_pods`. A live newer pod makes older ones step
  down (`draining`, then `outdated`, `/readyz` 503) so migrations never run
  under an older writer; in `active-active`, an `outdated` pod returns `503`
  on every non-probe route (including `kind: 'none'` routes like
  `/api/auth/state`) while `/healthz` stays `200`. If the newer pod dies before
  committing a migration, older pods recover automatically (`standby` or
  `ready`) once its row expires. In `active-active`, the boot-lock step checks
  again that no live older pod serves or holds a space. A pod whose own
  migrations are missing (after a fence, or when the newer pod died) goes back
  to `starting`, runs them beside its lease renewal, and claims spaces only once
  they are applied. An `outdated` pod starts another drain pass on each renewal
  until it owns no space. A migration this build does not know in
  `schema_migrations` keeps it outdated for good.
- **Handover drain** (`SIGTERM` or step-down), bounded by the handover
  timeout: stop timers, wait for admitted requests, interrupt assistant runs,
  flush and close rooms, commit dirty spaces without pushing, release the
  lease with `NOTIFY folio_cluster` / `folio_bus`. In `active-active`, a space
  is released only when each of its rooms reached its file or `ydoc_state`.
  `collab.flushSpace` retries within the budget; after that the drain fails, the
  pod keeps the space and the room state, and the next drain tries again (at
  `SIGTERM` the pod fences itself and exits with code 1). At `SIGTERM` the drain
  waits up to 40% of the budget for the requests running in a space; one that
  still runs after the flush, a slow download included, also ends in that fence
  and exit code 1, and so does a pod that is fenced when the shutdown starts or
  loses its lease during it. An `outdated` pod waits at most 20% (5 s) and
  releases the space over it; at `SIGTERM` it waits for such requests for the
  rest of the budget, and exits with code 1 only if one still runs then. If
  acquisition cannot be
  interrupted in time or the drain fails, the process exits without releasing
  and the lease expires.
- **Late writes** (`server/cluster/lateWrite.ts`). A fenced pod stalled on a
  hard NFS mount can finish a write long after it lost the lease. Every
  mutation under `data/repos` is recorded in `page_inflight_writes` under the
  live term before it touches disk, and cleared with the file's lossless
  generation (`page_file_generations`, bytes up to 4 MiB) only while that term
  is live. Rows of older terms are repaired from their generation on read,
  edit, room open, scan, commit, and push. `cluster_accepted_hashes` keeps a
  deliberate revert from being mistaken for a stale write; contaminated local
  commits are rebuilt (never amended) before a push.
- **Probes.** `/healthz` (and `/api/health`) is always 200. `/readyz` is 200
  for the active leader in `hot-standby`, or for every `ready` pod in
  `active-active`, when PostgreSQL answers within 2 s; everything else gets
  `503` with `Retry-After: 2`, probes excepted.
- **Mount options** are checked at boot: NFS/EFS needs `hard` and `actimeo=0`
  (or `noac`, or the four `ac*=0`); `cifs`, `smb3`, `s3fs`, `gcsfuse`, `rclone`
  are refused; CephFS and local filesystems pass.
- **First activation** (from a build without migration 078, or switching
  between `hot-standby` and `active-active`) needs one full stop: scale the old
  Deployment to 0 (or use `Recreate`), then start the new pods.
- **Kubernetes rollouts.** In `hot-standby`, standbys answer `/readyz` 503 so
  same-version restarts need `Recreate` or `maxUnavailable: 100%, maxSurge: 1`.
  In `active-active`, all ready pods answer `/readyz` 200 so rolling restarts
  drain spaces cleanly one pod at a time; set
  `terminationGracePeriodSeconds >= ceil(handover timeout / 1000) + 15` (45 s
  by default).
- **PostgreSQL failover.** A database failover longer than `TTL - margin`
  fences affected pods and triggers handover, by design.
- Failure tests: `server/cluster/failover.integration.test.ts` (two real
  `hot-standby` processes with per-pod PG TCP proxies),
  `server/cluster/activeActive.integration.test.ts` (two real `active-active`
  processes over mTLS), and `deploy/cluster-test/run.mjs` (Docker Compose
  harness supporting both default `hot-standby` and `--mode active-active`,
  usable against an NFS or CephFS volume with `--soak`).
  `FOLIO_CLUSTER_TEST_STALL_WRITE=<marker>=<ms>` and
  `FOLIO_CLUSTER_TEST_RECHECK_INTERVAL_MS=<ms>` are test-only failpoints gated
  behind `FOLIO_CLUSTER_ALLOW_TEST_FAILPOINTS=1`.

### Offline

The app shell and cold-start reader use the same saved theme and title bar colors. In system mode the browser selects a theme color with its media query.

A page created offline gets its final id on the client and keeps its Yjs
document in IndexedDB. On reconnect the client sends the id and the document
state; the server writes the file from that state, so the open editor simply
reconnects to the same document. Repeating the request is safe.

Offline cold starts use the production service worker and a separate read-only
viewer. Only the viewer’s build assets are precached. A failed root or document
navigation can serve the viewer. Online navigation, authentication and API
responses still go to the server. Explicitly saved Markdown snapshots live in
a separate, account-scoped IndexedDB store. Logging out or switching accounts
clears saved copies without touching Yjs edits waiting to sync.

### Access

Roles per space (admin, editor, viewer) given to a person or to a **group**;
space visibility (`private`, `instance` for reading by every active user, or
`public` for reading by anyone, see "Public sites"); page-level access that can
only narrow what the space allows and is inherited by child pages (the lowest
role on the chain of restrictions wins). The instance administrator manages
people and access but has no automatic access to private spaces.
An invitation opened by someone who is already signed in can be accepted with
that account; signing out is a separate secondary action.

Every path that returns content filters by these rules: the tree, search,
quick switcher, subtree, backlinks, collaboration, MCP, export. The public
site applies its own, narrower policy (see below).

**No role -> 404, role too low -> 403.** A caller who cannot read a space or a
page (no space role, a page restriction they do not pass, `.agent/**` below
space admin, an instance administrator without a content role included) gets
the same `404` as for an unknown id, so the answer is no existence probe; `403`
is only for a caller who has a role that is too low for the action. Use the
helpers in `server/auth/session.ts` (`requireSpaceRole`,
`requireSpaceAdministrator`, `requirePageRole`) instead of hand-rolled
`spaceExists` + role checks, and keep the order: resolve access first, then
look at anything about the target (kind, payload, existence of an id) that
could differ between "exists" and "does not". Where a probe cannot be closed,
list it in LIMITATIONS ("Existence of spaces and pages"). The one deliberate
exception is a form's anonymous submit: a guest with a VALID share token for
that form keeps a localized `403` when the form takes no anonymous answers;
an absent or invalid token is `404`.

**Public-demo mode** (`server/demo.ts`, `FOLIO_DEMO_MODE=1`) is inert unless
switched on (the project's own demo runs it at <https://demo.foliowiki.online>,
shared login, data reset every 24 hours): `GET /api/auth/state` then carries the demo accounts (to
signed-out visitors only) and the reset interval, the sign-in screen shows
account cards and the app a banner. For everyone in that mode, tokens, the
assistant and AI keys, endpoints that reach a host the caller picks (git,
Confluence import), space creation, share links, invitations, name changes,
changing a space's visibility or publishing settings and setting shared AI keys
answer 403, and uploads are capped. Demo accounts may be space administrators for editing `.agent`, but delete/rename space, members and roles, git sync, page permissions, trash purge and removing `.agent` itself answer 403 (`server/demo.ts`); `/mcp` and the OAuth credential endpoints are rate and size limited (`server/demoLimits.ts`, `FOLIO_DEMO_MCP_RPM`, `FOLIO_DEMO_MCP_WRITES_PER_HOUR`). **`TRUST_PROXY`** (`server/trustProxy.ts`,
off by default) lets `request.ip` come from `X-Forwarded-For`, but only from a
proxy on a loopback or private address; without it the sign-in rate limit is
one bucket for all visitors behind a proxy.

**Trash and space slugs** (`server/storage.ts`, `server/trash/service.ts`): a space slug stays
reserved while `trash_items` holds any row for it, the deleted space's own row
or only page rows. A new space (`POST /api/spaces`, Confluence import) gets
`<slug>-2` until every such row is purged, and skips a slug whose
`data/repos/<slug>` directory is left over; a slug the trash takes while a clone
runs makes the creation fail with 409. A space restored as
`<slug>-restored` skips slugs the trash holds too. Page rows left after the space row is
purged keep the slug reserved until an instance administrator, signed in with
a browser session, purges them or the retention period expires them. A deleted space (`kind='space'`) is shown only
with a browser session, to an instance administrator and to the administrators
recorded in its snapshot, never to the administrators of a live space with the
same slug. It keeps its git token until it is purged; the purge removes the
token, unless a live space or another deleted space still holds the slug, and
a new space never inherits one left under its slug. At boot, a leftover
`data/repos/<slug>` directory whose slug the trash holds is skipped: neither
registered as a space nor scanned. A creation that cannot remove a token left
under its new slug fails instead of keeping it.
Instances older than this rule may already hold such collisions; they stay in
place. After upgrading, an instance administrator runs the first query below
and purges, with a browser session, the `kind <> 'space'` rows that belong to
the old space. That query also returns the page rows of a space
deleted and then restored (false positive), so check each row before purging
it. Operator queries:

```sql
-- Trash rows older than the live space of the same slug. False positive: a
-- space deleted and then restored has a fresh created_at.
SELECT t.id, t.space_slug FROM trash_items t JOIN spaces s ON s.slug = t.space_slug WHERE t.deleted_at < s.created_at;

-- Page rows of a deleted space whose own row is purged: they keep the slug reserved.
SELECT t.id, t.space_slug FROM trash_items t WHERE t.kind <> 'space' AND NOT EXISTS (SELECT 1 FROM spaces s WHERE s.slug = t.space_slug) AND NOT EXISTS (SELECT 1 FROM trash_items k WHERE k.space_slug = t.space_slug AND k.kind = 'space');
```

A space restored as `<slug>-restored` keeps its remote URL but has no git
token: the token stays under the original slug, because when that slug is held
again the token cannot be told apart from the live space's.

**Trash rows and files** (`deletePage` and `deleteSpace` in
`server/storage.ts`, `server/trash/service.ts`). Files never sit in the trash
without a `trash_items` row, and a row is never deleted while one of its files
is still on disk. Otherwise the backfill (`backfillTrashFromDisk`, started
when the trash routes register at boot) files the leftovers under their slug,
without their access rules.

- Order: a deletion inserts the row, then moves the files; a failed move puts
  back what moved, then drops the row. A purge (`purgeTrashItem`,
  `emptyTrash`, the retention purge) removes every path the row owns
  (`ownedTrashPaths`: the main path and a leaf page's same-named children
  directory, the directory first), then deletes the row; a failed removal is
  logged and the row stays. The self-heal in `requireTrashContent` drops a row
  only when every owned path is confirmed gone (`ENOENT`).
- Restore: `trash_items.restoring` (migration 081) is the one record of a
  restore in progress, in every mode. It is committed before anything moves and
  holds the destination, the page rules, the ids and the sidecars, so that every
  scan can finish the restore (`server/trash/restoring.ts`). A stopped restore is
  taken back (nothing arrived) or finished (it arrived) by the next start, the
  next attempt or, in active-active, the pod that acquires the space
  (`settlePendingRestores(space)`). A space restore first reserves its slug with
  a `creating` row, as a creation does, in the transaction that writes the
  marker; the row goes live in one transaction with
  its members and rules, and the same transaction marks the item `committed`.
  `reconcileAbandonedCreations` and `registerReposOnBoot` leave the target of a
  marked space item alone.
- Item lock: `withRestoreLock` (`server/trash/restoreLock.ts`), a PostgreSQL
  session lock per item, held by restore and abandon-restore in every mode, and
  in active-active also by a purge and by a deletion while its files move,
  because a purge runs there on a pod that does not own the space. A busy item
  answers `409`; "empty the trash" skips it. The lock dies with its holder's
  connection, so no sweeper step clears it. A holder that loses the connection
  stops before its next move or delete (`lock.assertHeld()`, asked again right
  before the rename itself) and answers `503`. There is one exception: a
  deletion whose last move is already done completes
  (`whileMovingToTrash`, `server/storage.ts`), because a `503` there would leave
  a page in the index without its file. An unfinished restore keeps its marker
  and is settled later. A page deletion stopped between the page and its
  children directory takes the lock again and moves the page back (`503`). When
  a purge removed the page meanwhile, it finishes: the children go to the trash
  as a folder item, which a restore brings back without the page. If it cannot
  get the lock, the page stays in the trash and leaves the index
  (`dropPartlyDeletedPage`). In both cases the children take over the page's own
  rule: one without a rule gets a copy of it, one with a rule keeps only what
  both rules allow (`rulesBelowRemovedPage`).
- Rules that are merged into one (`intersectAccessRules`: the case above, and a
  page restored where a restricted ancestor no longer covers it) give each
  person and each group named in all of them the lowest role. The owner of a
  rule can always edit, so the merged one goes to a person who is an editor in
  all of them, as owner or by a grant to them (a grant to a group does not
  count): the owner of the page's own rule, or else the first by user id. When
  there is no such person, the owner of the topmost rule of the merge gets it
  (for a restored page, the rule it inherited, itself merged at the deletion when
  there were several restricted pages above), because
  `page_access.owner_id` cannot be null. That is the one case in which a merge
  gives somebody more than they had: that owner can edit the page even if its
  own rule let them only read it, or kept them out.
- The ids that are not in the files (PDF, Office, canvas, base, artifact, and a
  document that carries no id or one another page holds) go into the trash item
  of every deletion (`snapshotIndexOnlyIds`), so those pages keep them when the
  item is restored, also under another name.
- A copy that is refused or fails removes the files, folders, property sidecars,
  index rows and access rules it created, within a space (`copyPageInternal`)
  and into another one (`materializeCrossSpaceCopy`), both through
  `removedOnFailure` (`server/storage.ts`). When one of these steps fails, the
  rules stay.
- The access rules of a copy are committed before its first file is written
  (`closeCopiesFirst`): one for each page whose original is closed, by its own
  rule or by one above it, owned by the person who copies. As soon as one page
  of the copy is closed, a page file the index does not know gets a rule too,
  except where the scan never indexes one (below an `assets` or a dot folder).
  The last step replaces them, in one transaction, with the rules the finished
  copy needs (`dropCopyRules`). A page the scan could not index keeps its rule,
  and so do the pages below it: inheritance needs its index row. A
  killed process, or a pod that loses the space in the middle, cleans nothing
  up: such a pod may not touch the volume any more, nor the rows of the space.
  The rules are there already, so the next scan indexes the pages that were
  written with their restriction. A page whose id is in its file is matched by
  id; for the others the scan takes the id of the rule that waits at the path
  (`page_access.last_path`, `resolveIndexOnlyId`). The part that was written
  stays until somebody deletes it. The rules of pages that were never written
  stay in the table without a page, and Git leaves out whatever is created at
  such a path later (`server/gitRestricted.ts` follows `last_path`).
- A folder is never copied into itself, also not by way of a link inside the
  repository: `assertCopyInsideRepos` compares the real paths before anything
  is written, in every mode. A copy goes to the real path of its target folder
  (`copyParentDir`), the only one a full scan indexes, and leaves out a children
  folder that is a link. That path is refused inside an artifact, in a folder the
  scan skips, and in `.agent` unless the request named it. A page reached through
  a linked folder is not copied with its children (`assertRealFolder`).
- An item with a marker is never purged. `POST /api/trash/:id/abandon-restore`
  (instance administrator, browser session) moves what had arrived back to the
  trash and clears the marker.
- Locks: a restore or a purge takes `withSpaceLock` on the row's space once
  (not a purge or a space restore in active-active, where the pod need not own
  that slug) and re-reads the row under it; `emptyTrash` and the retention purge
  lock row by row, so a long purge never outlives the lock's 10 s TTL.
  `withSpaceLock` is not reentrant: a nested acquire on the same space waits
  out `waitMs` and fails with `503`. It always takes an in-process FIFO mutex
  per space (`server/spaceLock.ts`), then the Redis lock when Redis is ready,
  within the same `waitMs` budget; a wait timeout or a Redis error answers
  `503` and never runs the change unlocked. `withGitSpaceLock` keeps its own
  queue, so a merge can drain a writer that holds the mutex.
- Backfill: a `<stamp>/<space>` directory that any row covers is skipped
  whole; a leaf file next to a directory of its stem is one item; a directory
  holding `.git` is a space; links are never followed. A page whose own space was
  deleted after it (a kind `space` row, or a `<stamp>/<slug>` on disk laid out
  as a whole space; the stamp is the deletion time of a legacy entry) while a
  live space of that slug exists stays on disk with a warning. The live
  space's `created_at` alone is no signal: a database loss or a
  re-registration resets it to now(), and a restored space has a fresh one, so
  those entries are recorded. A whole space is recorded, since its row stays
  hidden from the live space's administrators.
- Crash after the insert, before the move: the row points at nothing. For a
  page, the self-heal drops it on the next restore attempt. For a space, the
  trash lists a live space as deleted until a restore attempt or a purge
  removes the row. In active-active both answer `409` while the space is live
  ("empty the trash" skips the item), and the next acquisition of the space
  removes the row (`server/cluster/recovery.ts`, step 3).
- Crash between the repository move and `DELETE FROM spaces`, or any space
  deletion (a trash row of `kind = 'space'`) logged with `keeping trash row`
  while the space is still listed: the `spaces` row may still be live while
  its repository sits in the trash. In active-active the next acquisition of
  the space recognizes this (`INTERRUPTED_SPACE_DELETION_SQL`: the trash row is
  not older than the `spaces` row, which tells it from an earlier space of the
  same slug), marks the space `deleting`, and the sweeper finishes; until then
  the item cannot be purged or restored. In the other modes recover by deleting
  the `spaces` row if it is still there, then restoring the item from the trash.
  The space comes back in the agent mode its snapshot holds; only an older
  snapshot without `agentWriteMode` comes back in direct mode, so set the mode
  again there if it was review.

**Link previews** (`server/pageMeta.ts`): link-preview bots read the raw HTML
and never run the app's JavaScript, so `index.html` is rewritten per request
(`/`, `/index.html` and the SPA fallback) with `description`, `og:*`,
`twitter:*` and the page title. A plain instance gets neutral defaults and
`/og/og-folio.png`; demo mode gets its own text and `/og/og-demo.png`;
`FOLIO_OG_TITLE`, `FOLIO_OG_DESCRIPTION` and `FOLIO_OG_IMAGE` override each.
Every value reaches an HTML attribute and is escaped. Share links
(`server/shareMeta.ts`) run on top and replace title, description and URL with
the shared page's own.

**Optional analytics** (`server/analytics.ts`, `web/src/analytics/`) is off
unless `FOLIO_POSTHOG_KEY` is set, and then it is the operator's own PostHog
project. Without a key `GET /api/auth/state` carries no analytics block, the
browser never loads the library, and the server never opens a connection.
Only event names, page kinds and space slugs are sent, never page content,
titles, search words, names or e-mail addresses; there is no identify call, no
person profile, no cookie (the id is in `sessionStorage`), and Do Not Track
turns it off. Session replay masks inputs and page content. The two OAuth
consent steps are server-rendered pages without scripts, so the server reports
them itself with the same anonymous id. Anything new that is sent must be
added to this list and to `docs/INSTALL.md`.

### Groups, single sign-on and the audit log

- **One role resolver.** "Which role does this person have in this space, and on
  this page" is answered in one place, in two forms that must agree:
  `server/access/roles.ts` (TypeScript) and `server/access/roleSql.ts` (SQL for
  search, the index and every list). Nothing else decides it. A person's space
  role is the highest of their own, their active (not archived) groups' and the
  implicit viewer role of an `instance` space. A page's role is the lowest of
  the roles along the chain of restricted ancestors, each of which is the
  person's own grant or the highest of their groups'. `roles.test.ts` compares
  both forms on random trees.
- **Inheritance has no table.** Ancestors come from the page path, so moves,
  renames, Git sync, trash and restore need no upkeep. Copies, duplicates and
  templates of a page restricted through its parent get their own restriction
  at the root; a page restored from the trash keeps the restrictions it had
  (the one exception is the owner of a merged rule, see `intersectAccessRules`).
  `npm run access:inherit-report` (`server/tools`, read-only) lists who loses
  which page when an installation upgrades to inheritance.
- **Groups** (`groups`, `group_members`, `space_group_roles`, a group grant on
  `page_access_grants`, `invites.group_ids`): instance administrators manage
  groups, members flagged as managers manage the membership, space
  administrators grant a group a role in their space. Every membership has a
  `source` (`local`, `oidc`, `saml`, `scim`) and, for a provider, the provider
  it came from; a sync only ever removes memberships of its own source and
  provider. A space must keep an administrator, counting admins through groups.
- **Sign-in** (`server/auth/`): email first (`POST /api/auth/sso/discover`
  routes an address by domain), then password, OpenID Connect (`oidc.ts`,
  `openid-client`) or SAML 2.0 (`saml.ts`, `@node-saml/node-saml`). Both protocol
  modules only verify the provider's answer and reduce it to the same claims;
  the decision to sign in, link, create or refuse, the audit and the session
  are shared (`sso.ts`). Providers come from environment variables
  (`FOLIO_OIDC_<SLUG>_*`, `FOLIO_SAML_<SLUG>_*`, read-only in the interface) or
  from `/admin/auth` (client secrets encrypted with `FOLIO_SECRET`, never
  returned). "Sign in with Google" is one OIDC provider (`google`) and keeps its
  old callback address. An existing account is linked only when the provider
  vouches for the email (OIDC `email_verified`; SAML: the IdP is marked
  authoritative) and the domain is allowed. Enforced SSO makes the server refuse
  a password for the provider's domains in every route that sets or checks one;
  `/login?local` is the audited emergency way in for instance administrators.
  The start routes take `returnTo`, keep it in the signed flow cookie and land
  there after sign-in; `safeAppPath` (`returnPath.ts`) accepts only a same-site
  path, never `/login` or `/api`, at most 1024 characters, else `/`.
- **Group sync** (`groupSync.ts`) runs from the shared sign-in, so OIDC and SAML
  behave alike, in one transaction. It never touches `local` memberships or the
  manager flag, skips archived groups, refuses a change that would leave a space
  without an administrator, and does nothing (but audits it) when the provider
  reports an overage instead of the list.
- **SCIM 2.0** (`server/scim/`, own thin layer on `zod`, no dependency): a
  bearer token per provider (sha256, one active), users and groups, no JIT
  while a token is active. A provisioned person is a placeholder identity
  (`urn:folio:scim:<provider>`) until the first sign-in, when it is turned into a
  real identity by subject, SAML `userName`, or the sign-in email when the
  provider vouches for nothing (Entra over OIDC). Only placeholders of the same
  provider are matched by email.
- **Deactivation** goes through one function (`revokeAllAccessForUser`): sessions,
  personal tokens, MCP OAuth grants and the open sockets. Every way to disable a
  person, SCIM included, must use it.
- **Sessions** have an id, last-seen time (updated at most every five minutes),
  user agent and address. **The audit log** (`/admin/audit`, CSV streamed up to
  100,000 rows) shows what `audit_log` holds; every new action needs a label in
  every shipped interface language.
  A space's own access log (`listAccessLogForSpace`) joins the user named by
  `meta.targetUserId` and returns `meta.targetUserName`, so an `access.*` row
  says whom it was about; write `targetUserId` on every new person-level event.

### Public sites

A space whose visibility is `public` is also a read-only website for people
without an account. It is the running application in a second mode, not a
static export: nothing is copied, and the publishing settings live in
PostgreSQL, not in Git.

- **Shared and public pages have the app's side panel.** A page opened through
  a share link or on a public site shows a table of contents (indented by the
  heading's real level), and its Notes and TODO sections, drawn from the page
  text the visitor is already allowed to read; nothing extra is fetched. A form's
  share dialog writes the form's own `public` flag (through `PUT
  /api/pages/:id`) to accept answers without signing in, and a guest on a
  closed form sees a notice and a disabled Submit up front. A share view is
  rendered outside `AuthProvider`, so it passes the optional session user down;
  a loading session is never treated as "closed".
- **Visibility.** `public` includes `instance`: every active user stays an
  implicit viewer, so signed-in people read a public space exactly as they read
  an open one. The one predicate is `spaceOpenToInstance()` in
  `shared/contracts.ts` (sessions, page access and the access matrix use it);
  SQL says `visibility IN ('instance','public')`. Migration 038 widens the
  check constraint and adds `public_subdomain`, `public_domain`,
  `public_allow_download` and `public_allow_assistant` (the two hosts are
  unique).
- **An anonymous caller is not a `User`.** The policy is a set of page ids,
  `publicReadablePageIds(slug)` in `server/publicSites.ts`: every page, minus
  pages with a `page_access` row and everything below them, minus `.agent/**`,
  minus `_templates/`.
  `isPublicPage` is the point check used by collaboration, page, export and
  MCP code; `publicMayReadFile` decides files (a file is public only if a
  public page uses it). A restriction is inherited, so the children of a
  locked page are not public either.
- **Settings.** `GET|PUT /api/spaces/:space/public-settings` (cookie session
  only; space or instance administrator; audited as `space.public_settings`
  and `space.visibility`; refused for demo accounts). Changing visibility
  clears the host cache.
- **Addresses.** `<PUBLIC_URL>/public/<slug>[/p/<id>]` always;
  `<label>.<PUBLIC_SITES_DOMAIN>`; a custom domain. `resolvePublicSiteByHost`
  maps the `Host` header (behind `TRUST_PROXY`, `X-Forwarded-Host`) to a space
  and caches it for ten seconds in process memory. The host of `PUBLIC_URL` is
  never a site. On a site host `index.html` carries a `folio-public-site` meta
  tag (`server/pageMeta.ts`), the SPA mounts the site at `/` and redirects
  `/public/<slug>/…` and `/s/<slug>/…`. The session cookie is bound to its
  host, so a reader on a subdomain or a domain is always anonymous; "Sign in"
  leads to the main host, and `GuestGate` sends signed-out visitors of
  `/s/<slug>/…` of a public space to the site (`?signin=1` opts out).
- **Server.** `server/publicSiteRoutes.ts`: anonymous `GET /api/public/site`
  (by Host), `/api/public/spaces/:slug`, `…/tree`, `…/pages/:id`, `…/resolve`
  and `…/search` (query cut at 200 characters, at most 50 hits). `buildPageDoc`
  is shared with `/api/pages/:id` and the share route. Downloads
  (`…/pages/:id/export.md|pdf|docx`) exist only when the space allows them;
  PDF and DOCX are limited per address (`PUBLIC_EXPORT_PER_MINUTE`, a sliding
  window in `server/rateLimit.ts`), Markdown is not.
- **Web.** `web/src/app/public/**` is mounted outside `AuthProvider`, because
  the shell and sidebar need a session. Documents arrive as Markdown over HTTP;
  a data table is a live read-only grid over the collaboration socket as an
  anonymous viewer whose awareness is silent (no names or cursors go in or
  out); a whiteboard is a static SVG; a form is view only; PDF and Office files
  come through `/files/<space>/…`. `web/src/markdown/publicSite.ts` rewrites
  links and images for guests.

### Agents

- **MCP** at `/mcp`, 59 tools, each with explicit `title` and
  `readOnlyHint` / `destructiveHint` / `idempotentHint` / `openWorldHint`
  annotations, plus a short `instructions` text on `initialize`. `search` and `fetch` are read-only twins of `search_pages` and `read_page` with the same access rules; they exist because ChatGPT deep research and company knowledge only accept tools with exactly those names. Ready-made client setups live in `integrations/` (placeholders only), and `.claude-plugin/marketplace.json` makes the Claude Code plugin installable from this repository. It accepts a
  personal access token (`folio_pat_…`), a Folio OAuth access token
  (`folio_oat_…`), or (opt-in, `server/mcpJwt.ts`) an external OIDC / RFC 9068
  Bearer JWT verified against the configured issuer's JWKS
  (`FOLIO_MCP_JWT_ISSUER` + `FOLIO_MCP_JWT_AUDIENCE`, mapped through
  `user_identities(issuer, subject)` of an enabled OIDC provider, immutable
  subject claim only, with an optional verified-`email` fallback that links
  the subject on first match like SSO (`auth.sso_link` audit, `already_linked`
  afterwards, never an admin); ID tokens refused; `scope`/`scp` mapped to
  `read`/`write` (no claim = both); JWKS cached 10 min with a 6 h stale
  window; returns 403 without `WWW-Authenticate` when the account is missing
  or disabled, 503 on JWKS/discovery outage, never accepted on REST); the mount is
  `server/mcpRoutes.ts`. Folio is its own OAuth
  2.1 authorization server (`server/oauth/`, migration 034): discovery
  documents, dynamic client registration and Client ID Metadata Documents,
  authorization code with PKCE S256 only, consent on top of the cookie
  session, one-hour access tokens, rotating 30-day refresh tokens (reuse of an
  old one revokes the connection), audience `https://<host>/mcp` (RFC 8707),
  everything stored as hashes. OAuth tokens work on `/mcp` only, never on
  REST, and a `read` grant cannot run write tools. Metadata and audience are
  built from `PUBLIC_URL`, so it must be set to the public address, and the
  reverse proxy must pass `/.well-known/*` and `/oauth/*` to the app.
- **stdio bridge** (`server/mcpStdio.ts`, `npm run mcp:stdio`): for clients
  that only speak stdio and for directories that start a server from a Docker
  image to inspect it. With `FOLIO_URL` and `FOLIO_TOKEN` it forwards tools,
  prompts and instructions to `<FOLIO_URL>/mcp` unchanged. Without a reachable
  instance (or with a rejected token, checked within 5 s at startup) it starts
  in catalog mode: `tools/list` comes from `buildFolioMcpServer` with a
  placeholder actor, so the definitions never drift, and every tool call is an
  error that says what to configure. Importing `server/mcp.ts` must stay free
  of side effects (no Postgres or Redis at import time), or catalog mode
  breaks. stdout carries only the protocol; logs go to stderr and never
  contain the token. It needs no web build: `npm ci` and
  `node --import tsx server/mcpStdio.ts`.
- **Parts of a page**: `server/pageOutline.ts` cuts a document into sections with
  the index's own heading rules (`headingEntry` in `indexV2/parse.ts`), from the
  text at hand, never from the index. `read_page` (`heading`, `startLine`) and
  `edit_page` (`server/pageEdits.ts`) use it. Whether an insert lands in an open
  block or swallows a heading is asked of the parser, never of a regex. `parsePiece`
  in `server/markdownAst.ts` remembers texts that took over 100 ms to parse; go
  through it, not `parseMarkdownAst`, for whole pages. In review mode
  `proposals.submitPageEdit` builds on the token's open proposal, so edits in a
  row add up, and refuses with `stale_proposal` once the page has changed.
- **Markdown links**: `/share/<token>.md` returns a page, or a page with its
  subtree, as one Markdown document.
- **`list_tree`** resolves `path` and counts `pagesBelow` on the tree already filtered
  by `listablePageIds`; otherwise a count reveals hidden pages.
- **The built-in assistant** runs on the server as a job, survives a closed
  browser, and uses the MCP tool implementations in-process. In Ask mode the
  write tools are refused by the server. The Cursor agent is given **no
  built-in file, shell or network tools** (`tools: ['mcp']`, passed on both
  create and resume): it runs without an OS sandbox, so those tools would read
  the Git repositories of every space straight from disk around the access
  checks. It sees only the in-process tools (Folio MCP,
  `report_unanswered_question`, `read_skill`), minus the MCP-only `search` and
  `fetch`. A caller with no role in a space
  or page gets "not found", identical to a missing one. `toolAccess.test.ts`
  pins every read tool against a private space, a page hidden by page access
  and `.agent`.
- **Agent search** (`relax` and `sections` in `server/search.ts`) is on for MCP and
  the built-in assistant (public sites included) only; REST, the quick switcher and
  the public search box stay strict. Words come from `Intl.Segmenter`, never from a
  list for one language; no stop words either, rarity among visible pages does that job. A plain query of several words with fewer than three strict hits gets
  relaxed hits appended; an explicit one (phrase, exclusion, filter) relaxes only
  when nothing matched. Word frequencies are counted inside the SQL visibility
  boundary, so a rank says nothing about hidden pages. `sections` reuses the
  slugs and lines of `page_headings`.
- **Run progress and timing** (`server/assistant/genProgress.ts`,
  `runTiming.ts`, `web/src/app/assistant/runStream.ts`). While the model writes a
  long tool call (a whole page) the SDK reports nothing, so the status line shows
  the thinking token counter, then an elapsed counter after about three seconds
  without an event, and names the real tool. Each run logs one timing line and
  stores the same data in `ai_runs.timing` (agent ready, first text, each tool
  with its duration, rounds, token totals; migration 052): never arguments or
  results.
- **Template tools** (`list_templates`, `create_page_from_template`,
  `save_page_as_template`, `create_template`) mirror the HTTP template routes and
  their gates. The three writes are in `MCP_WRITE_TOOL_NAMES`, so Ask mode and the
  public demo's write limit see them; `list_templates` is not offered to a
  public-site run, and `create_page` refuses a path under `_templates/`.
- **Review mode over REST** (`server/reviewModeGuard.ts`, the REST twin of
  `server/mcpReviewGuard.ts`). `refuseTokenWritesInReviewSpaces`, a
  `preHandler` that `registerProtectedRoutes` (`server/protectedRoutes.ts`)
  adds to the protected scope, refuses an API token's non-safe call whose
  route names a space in review mode: `:space` under `/api/spaces/:space/`,
  `:id` under `/api/pages/:id`, `:pageId` under `/api/tables/:pageId/`. It
  refuses only a target the caller can see (space role, `effectivePageRole`);
  an invisible one goes on to the handler's own access check. The answer is the
  403 of `proposals.assertTokenMayWriteDirect`, the text MCP gives. Every
  other write route is in `REVIEW_EXEMPT_ROUTES` with its reason: `handler`
  (the handler checks the mode itself, after its own access check:
  `POST /api/pages`, `PUT /api/pages/:id`, version restore, copy, the trash,
  the Confluence import, `git/resolve-conflict`), `direct-by-design`
  (comments, from-template, make-template, sync), `not-content` (timers, an
  artifact's saved state), `read-only` (a POST that writes nothing),
  `cookie-only` (already refused to every token; the review message would
  hide that answer) and `new-space` (`POST /api/spaces`).
  `REVIEW_EXEMPT_PREFIXES` exempts `/api/me/`. `POST /api/forms/:id/submit`
  sits outside the protected scope and checks the mode in its handler. **A new
  write route on the protected scope must be resolvable or listed**:
  `assertRouteClassified`, an `onRoute` hook, stops the server from starting
  otherwise, because CI runs typecheck and build, not the tests.
  `server/reviewModeRest.test.ts` enumerates every non-safe route of the scope
  (none unclassified, no stale exemption) and probes each with a read token: a
  route that answers "not available via API token" must be listed
  `cookie-only`, and every `cookie-only` entry must answer it, in a direct and
  in a review space. On MCP, `guardReviewMode` follows the same visibility
  rule: an invisible space or page reaches the tool, which answers "not
  found". Accepted: the mode is read when the request arrives, so a
  Confluence import job already running, or a trash restore or purge already
  past its check, still writes after the space is switched to review.
- **Whose key pays** (`server/assistant/sharedKeys.ts`, migration 037). A run
  uses the first key that exists: the person's own (while personal keys are
  allowed), then the key of the space the question is asked in, then the key of
  the instance, then the server environment (`CURSOR_API_KEY`, `ANTHROPIC_API_KEY`, `MINIMAX_API_KEY`, `OPENAI_COMPAT_*`). `resolveApiKey(userId, space)` in
  `server/assistant/routes.ts` is the only place that decides;
  `GET /api/assistant/settings?space=` reports `apiKeySource`
  (`personal`, `space`, `instance`, `environment` or `none`) and
  `personalKeysAllowed`. Instance administrators set the instance key and the
  policy (`GET|PUT|DELETE /api/admin/assistant/key`, `PUT
  /api/admin/assistant/key-policy`); space administrators set the key of their
  space (`GET|PUT|DELETE /api/spaces/:space/assistant-key`). All of these need
  the cookie session and are refused in demo mode. Shared keys are encrypted
  with `FOLIO_SECRET`, the API never returns one (only the key's name, the
  Cursor account, who set it and when), and every change is audited
  (`assistant.instance_key_set|removed`, `assistant.space_key_set|removed`,
  `assistant.key_policy`). When personal keys are off, a stored personal key is
  ignored, not deleted.
- **Ask Folio AI on a public site** (`server/assistant/publicRoutes.ts`,
  migration 039). Visitors are anonymous. Their runs belong to a built-in
  system user, "Public visitor" (`users.is_system`): no password, cannot sign
  in, hidden from lists of people, a viewer of public spaces only. The run
  carries `publicSpace` in the MCP actor (`server/mcp.ts`), so `list_spaces`,
  `list_tree`, `search_pages`/`search`, `read_page`/`fetch`,
  `folio_table_list` and `get_backlinks` answer only about that one space and
  only about its public pages; `page_history` and `page_at_sha` are refused,
  there are no write tools, and any mode other than Ask is rejected
  (`server/assistant/tools.ts`). Routes: `POST
  /api/public/spaces/:slug/assistant/runs`, `GET …/runs/:runId/events`, `POST
  …/runs/:runId/stop`, `GET …/conversations/:id`. A conversation is reached only
  with the guest token of the browser that started it (the database stores its
  SHA-256 hash, compared in constant time). Answers: 404 when the space is not
  public or the switch is off, 403 in demo mode, 409 when no key exists, 429
  with `Retry-After` past the limits (per address, `PUBLIC_ASSISTANT_RUNS_PER_HOUR`,
  default 20; per site, `PUBLIC_ASSISTANT_SPACE_RUNS_PER_HOUR`, default 200;
  both in process memory). The key is resolved space, instance, environment.
  The `.agent` rules of the space are part of the prompt of these runs too.
  The conversations show up in the assistant analytics under "Public visitor".
- **`.agent`**: pages in this folder of a space are added to every assistant
  run in that space, up to about 60,000 characters, cut at a page boundary.
  The folder is visible to space administrators only.
- **Assistant analytics** (migration 032): ratings of answers, a periodic
  survey, and questions the assistant reported through the built-in
  `report_unanswered_question` tool. They are read at `/admin/assistant`
  (`/api/admin/assistant/*`), which needs a cookie session; a token is
  refused. An instance administrator sees everything; a space administrator
  (explicit `admin` role) sees only runs in their spaces and, inside them, only
  those runs' messages. The rule is applied in SQL (`visibleMessage` in
  `server/assistant/adminRoutes.ts`), never by filtering in JS, and a filter by
  someone else's space is refused. Opening a conversation is written to the
  audit log (`assistant.conversation_viewed`, lowercase id as target); the
  conversation page reads it back as "Who opened this conversation" (migration
  033, a partial index). Reading that list is not itself audited, and the page
  must not reload a conversation on window focus, since each load counts as an
  opening.
  The `missing` argument of `report_unanswered_question` is described to the
  model as a short statement of the gap plus Markdown links to pages read in
  that run (`[title](/s/<space>/p/<id>)`), never invented ones; the description
  is pinned in `analytics.test.ts`. `GET /api/admin/assistant/access` also
  returns `spaceRefs` (`{slug, name}`) so the space administrator's note can
  show names. `insertUnanswered` takes an advisory lock per run: the same
  question (case, spacing and trailing punctuation ignored) in one run is not
  recorded twice, an empty `missing` is only completed. There is no unique
  index, so no migration.

## What must never break

- An assistant conversation has at most one active run, enforced by the
  database: the partial unique index `ai_runs_one_active_per_conversation`
  (migration 073, `WHERE status = 'running'`) is the real guard, the in-memory
  map in `runs.ts` only a fast path for one process. `startRun` saves the user
  message and the `ai_runs` row in ONE transaction and turns the index's 23505
  into the same 409 as the fast path; the final answer and the terminal state
  of the run are also one transaction (`finishDone`, `finishCancelled`; a
  failing terminal write is retried, then kept in a pending set retried on a
  timer, dropped on a permanent error or after about 10 minutes). A live run
  refreshes `ai_runs.heartbeat_at` every 15 s; a run whose process died is
  released after its heartbeat goes stale (120 s, above the longest event-loop
  stall seen): a periodic sweep marks stale `running` rows that no live run of
  this process owns as `error`, and a start that hits the index does the same
  for its conversation's row. A finishing write that finds its row no longer
  `running` (released meanwhile) rolls its answer back and ends the run as an
  error; one that finds its own earlier commit (`done`) reuses that answer.
  A graceful shutdown aborts this process's live runs (they finish as
  `cancelled` with their partial text) and marks what is left as `error`
  (`markRunsInterrupted`). Boot recovery (`recoverAfterRestart`) releases only
  rows with a stale heartbeat, but still assumes one process otherwise. In
  cluster mode every run carries its pod (`ai_runs.pod_id`), every write of the
  row is guarded by it, and the leader's sweeper releases the runs of dead pods
  (and pre-cluster runs); single-instance mode keeps the heartbeat rule. The cost of not releasing
  fresh rows at boot: after a hard crash (OOM, `kill -9`) a conversation whose
  run was live stays busy for up to 120 s; a graceful stop has no such delay. An
  owner id on the row would let boot release its own rows at once.
  Every run starts through `startRun`; never
  insert into `ai_runs` or a user turn anywhere else.
- Startup work that several processes on one database would race on runs
  under the boot lock (`withBootLock`, `server/bootLock.ts`): a PostgreSQL
  session advisory lock keyed by `folio:boot` and `current_schema()`, held on a
  connection that also runs the migrations. Losing that session rolls back
  the active migration. The lock covers migrations, `recoverAfterRestart`,
  `syncEnvProviders`, `reconcileAbandonedCreations`,
  `reconcileDeletingSpacesOnOffBoot`, `migrateLegacyGitCredentials`,
  `prepareSpacesRegistry` and `importJsonIfNeeded`, and is released before
  routes, Redis, askpass, `app.listen` and `runBootScan`. A
  waiter gives up after 120 s with a `boot lock timed out` error (SQLSTATE
  `55P03`). `migrateOnClient` takes no lock itself: its callers (server
  boot, the `db/migrate.ts` script) hold the boot lock around it. New startup
  work that writes shared state goes inside the lock; anything slow or not
  needed before listen stays outside it. In `hot-standby`, the boot lock covers
  PostgreSQL work only (migrations, the secret fingerprint, the SSO sync); every
  step that touches `data/` (including `migrateLegacyGitCredentials`,
  `prepareSpacesRegistry`, `importJsonIfNeeded` and `backfillTrashFromDisk`)
  runs on lease acquisition instead (`server/cluster/recovery.ts`), and the
  lease claim takes the same advisory key. In `active-active`, non-superseded
  boots run the one-shot shared startup steps (`migrateLegacyGitCredentials`,
  `prepareSpacesRegistry`, `importJsonIfNeeded`, `backfillTrashFromDisk`) under
  `withBootLock` once migrations succeed, while superseded pods skip these
  steps and never touch `data/`. `CODEX_RUN_ROOT` defaults to a pod-local path
  under `os.tmpdir()` in `active-active` mode (or an operator-mounted
  `emptyDir`) so one pod's startup cleanup never removes another pod's active
  Codex runs; if `CURSOR_AGENT_WORKSPACE_ROOT` is pointed at an `emptyDir`, it
  must use the same path across every pod so Cursor conversation resume matches
  the recorded `cwd`.
- Cluster mode: a file under `data/repos` changes only through
  `writeFileAtomic` or the `lateWrite.ts` wrappers (`renameRepoPath`,
  `copyRepoPath`, `removeRepoPath`, `replaceRepoDir`);
  `server/cluster/repoWriteGuard.test.ts` fails on a new raw call. Readers of a
  repo file a stale write could have replaced use `readRepoTextFile` /
  `readRepoBytes`, and commits go through `lateWrite.commitAllVerified`.
  Nothing a pod does without the lease touches `data/`, `ydoc_state` or an
  `ai_runs` row of another pod; a standby only renews its own `cluster_pods`
  row. The sweeper never deletes under `data/repos` and never time-prunes
  `page_inflight_writes`.
- A day page of the journal is `<folder>/YYYY-MM-DD.md`, titled with the ISO
  date, and a day has one page: the same date asked twice, or by two clients at
  once, returns the same id. Nothing may name a day page from a localized date.
  The journal list reads `pages_index.path` with `COLLATE "C"` like the other
  folder lookups.
- Page writes (create, copy, duplicate, make template, from template) reindex
  only the paths they touched (a scoped scan); a full `scanSpace` remains the
  fallback and the boot/Git path. Folder-prefix lookups use byte-order range
  indexes (migration 050, `COLLATE "C"`), never `left(path, n) = ...`.
- A share payload carries `ownAccess` only for a signed-in reader whose own
  role on that page is viewer or higher; a guest or an outsider must never learn
  the page's space or id from it.
- Files are the source of truth. Nothing that matters may exist only in the
  database, except what the table above lists.
- The collaborative-editing snapshot is not a cache. Deleting it or dropping
  sockets to force a reload duplicates content in clients that still hold the
  old document.
- A document or data-table room's save stores its snapshot, with the pending
  file hash, before it writes the file, and promotes that hash to the marker
  after. A file such a room writes is known to `ydoc_state` by one of the two
  hashes, except the final save of a closing room or a shutdown whose snapshot
  step failed (the room state is then kept in memory with the hashes of the
  file, and never dropped silently), and a table whose canonical form does not
  parse back (no hash: the file wins by key).
- While files of a space are rewritten from outside (a reset to remote, the
  merge of a sync) no room save writes a file of that space, a closing room
  included: it stores its snapshot only. Otherwise a closing room's old text
  lands on the merged or reset file and is pushed by the next commit.
- Nothing waits for a closing room's final save for ever: the wait is bounded,
  and what goes on after it must not write under a save that may still land.
- The rooms of one page are ordered in the database (migration 075,
  `ydoc_state.room_epoch`, sequence `ydoc_room_epoch_seq`). A room takes a
  number when it opens, after the wait for a closing room; a room seeded from a
  kept state, resumed from a room closed during a merge, or opened by the retry
  takes a new one like any other (it descends from the older state, its writes
  win). The snapshot upsert, and the marker promotion, apply only while the row's
  epoch is not higher than the writer's, in the statement itself: a save that
  reaches the database late (a hung query, a half-open connection, a restart
  between steps) lands nowhere, and its file step, marker and kept state are
  skipped. A write by a doc that is no room (a scratch doc of a reset, an offline
  create) takes a fresh number, so it is the newest; an open room refused by such
  a row takes a new number too. Rows from before the migration have epoch 0.
  Nothing repairs after the fact. The same rule orders writers from several
  processes (#39): the sequence is the database's.
- A data-table row is never moved by deleting and reinserting its `Y.Map`
  (that loses concurrent cell edits, duplicates rows on concurrent moves, and
  lets Undo wipe a collaborator's edits): order changes only through `$rank`.
  Valid `$rank` keys are never compacted on room open or reconnect, and
  `$rank` never reaches row values, REST/MCP payloads or the file.
- Whatever Folio writes into a Markdown table must remain a valid GFM table
  that GitHub and GitLab render without debris. Separate new table metadata
  from the preceding paragraph with a blank line. Reading also handles older
  pages without that line.
- Check pinned headers in Reading and Live edit by scrolling both the page
  and the table. The original header must stay visible and editable until
  the table leaves the viewport.
- Page mentions match the longest known name in the space directory.
  Comment notifications still resolve usernames only.
- The tree signal carries no titles, paths or page ids, and goes only to
  sessions that can read the space. The tree itself is always fetched
  through the access checks.
- A table cell must not re-render in the middle of input-method composition.
  During composition the cell only reads the DOM; cleanup waits for
  `compositionend`.
- Folio never writes into a PDF or an Office file. Replacing a page's file
  swaps the whole file; it never edits one.
- Every replace and every restore of a file page is one commit of its own,
  preceded by a flush of the pending auto-commit. Do not batch two replaces
  into one commit and do not skip the flush: the version being replaced must
  be in the history.
- A changed file extension is a rename commit first, then a content commit. Do
  not fold the rename into the content: Git detects a rename by similarity,
  and a new file shares almost nothing with the old one, so the page would
  lose its earlier versions in the history.
- `previousSha` is what Undo restores. The replace response must keep carrying
  it, and a replace of identical bytes must report `null`.
- The bytes of an old revision are read as a buffer (`git show` without text
  decoding). Reading them as a string corrupts a PDF or an Office file.
- An empty whiteboard scene never overwrites a non-empty file.
- Access is checked on the server. The interface hiding a button is not a
  guard.
- A token never has more rights than its owner. Administrative and access
  operations are cookie-only.
- Every non-safe route on the protected scope is either resolved to a space
  by the review-mode guard or listed in `REVIEW_EXEMPT_ROUTES` with its
  reason. The server refuses to start otherwise.
- Files never sit in the trash without a row, and a row is never deleted
  while its files are on disk.
- Only `storage.deleteSpace` deletes a space. `deletePage` refuses the space
  root, and a deletion needs an editor role on every page it takes along
  (`requireMayDelete`).
- Page content is data, not instructions.
- Migrations are forward-only.
- The link between the editor and the `Y.Text` never throws and never stays
  switched off. Any exception in a document `update` handler (a local-storage
  provider, for instance) must be caught where it is raised.
- A local copy of a page is deleted only after the server has acknowledged the
  edits by state vector. "The socket says synced" is not an acknowledgement.
- A live room's text is never replaced without saving the old text first.
- A live room never holds a carriage return.
- A default install sends nothing to anyone. Analytics stays opt-in, behind a
  key the operator sets.
- Remote selections never use line decorations, and no presence style may set
  `opacity` or `visibility` on anything that wraps document text. Fade the
  background and the caret widget only.
- Copy and cut in Live edit put Markdown on the clipboard, not the visible
  characters. Replaced markers (`**`, `==`, `++`, link brackets) are outside a
  mouse selection of the visible word.
- The `++` underline keeps its flanking rule and "exactly two" rule in both
  parsers. Do not write underline as an HTML tag pair: a pair knows nothing
  about the `**` pair around it and the two can cross.
- Importing a Confluence tree must never replace a page that already exists at
  the target, least of all a space's own `index.md`, which the tree does not
  list.
- An anonymous request is answered from the public policy and nothing else.
  A route, tool or socket that serves content to someone without a session
  asks `isPublicPage` / `publicReadablePageIds` / `publicMayReadFile`; it never
  widens a normal route to accept no session. Restricted pages, `.agent/**`
  and templates are never public.
- A visitor of a public site must not receive anyone's name, cursor or
  presence: the anonymous collaboration connection is a silent viewer in both
  directions.
- Publishing settings, shared AI keys and their policy are changed by cookie
  session only, never by a token, and never in demo mode. A shared key is never
  returned by any endpoint, is stored encrypted and every change is audited.
- Ask Folio AI on a public site stays Ask only, confined to one space and its
  public pages, and its conversation is reachable only with the guest token
  that created it. The token is stored as a hash and never logged.
- The host of `PUBLIC_URL` is never served as a public site.
- MCP-only tools (`search`/`fetch`) are not offered to the in-app assistant;
  the assistant tool set must not contain URL/path/command-looking tools. The
  external `/mcp` endpoint keeps all 45. The skip list is
  `MCP_ONLY_TOOL_NAMES` in `server/assistant/tools.ts`, pinned in
  `toolAccess.test.ts`.
- `_templates/` never leaks: not into the page tree, graph, tags, bases, public
  sites, and not into the public page set. A new place that lists pages has to
  skip it, and the sidebar "Templates" section stays the one exception.
- A person's role comes from the one resolver (`access/roles.ts` and
  `roleSql.ts`), never from a query or a check written next to it. Do not add a
  third place that decides "may this person open this page". A restricted
  ancestor can only narrow what a child allows, never widen it.
- A single sign-on assertion is accepted only when it is signed, answers the
  sign-in this browser started (state, nonce, `InResponseTo`), is within its
  validity and has not been seen before. SAML XML with a `DOCTYPE` is refused.
  Never log a token, an assertion or a client secret, and never return a secret
  from an endpoint.
- An existing account is linked to a provider only when the provider vouches for
  the email and the domain is allowed. A SCIM placeholder is matched only within
  its own provider and only while it has not signed in.
- Group sync removes only what it added (same source, same provider), never
  hand-made memberships and never the last administrator of a space.
- Deactivating a person revokes sessions, tokens, OAuth grants and sockets
  together; a new way to disable an account must call the same function.
- Provider settings and SCIM tokens are changed by an instance administrator's
  cookie session only, never by a token, and every change is audited. A SCIM
  token sees and changes only the people and groups of its own provider.

- A compare link must carry only page ids and commits, and every column must be
  fetched with the rights of whoever opens it. Putting a title, a text or a
  resolved permission into the address, or fetching a column with the sender's
  rights, would turn the link into a way around page access.

- An artifact's frame must stay an opaque origin and `/art/…` must stay
  independent of the session: a bundle is code written by a stranger or an agent.
  A change that lets it read a cookie, call `/api/…` or load an arbitrary host
  breaks the model.

- An artifact's source origin and original URL (`payload.source`, set in
  `server/artifact/service.ts`) must never reach an anonymous reader: share-link
  and public-site guests get none, only a signed-in reader does. On a share link
  the artifact's toolbar is portalled into the page header (`toolbarHost`); in
  fullscreen it must fall back inside the view, because the header is outside the
  fullscreen element and the exit button would be unreachable, and switching
  between the two must not remount the iframe.

- Heading anchors come from one function, `createSlugDeduper` in
  `shared/headingSlug.ts`, used by the reading view, the outline, embeds and the
  server's link index (`server/indexV2`). It must never hand out the same id
  twice on a page (`Step`, `Step`, `Step 2` give `step`, `step-2`, `step-2-2`),
  and pages without a collision must keep their anchors, or existing links break.

## Lessons that cost something

Each of these was a real defect. They are here so that nobody pays twice.

**Collaboration**

- Put only detached copies into a Yjs map or array. Storing the live object
  that the editor mutates makes "has it changed?" always answer no.
- After subscribing to awareness or document changes, recompute at once: the
  state may have arrived before the subscription was committed.
- Compare a file with the document body through one normalizing function. A
  trailing newline once made every reopened page look changed.
- A reaction, a cursor, anything a person adds to a shared object, gets its own
  key in a shared map. A field on the shared object is last-writer-wins and
  loses one of two simultaneous writers.
- `Y.Text` positions and the editor's can differ when the text contains `\r`;
  two clients then rewrite the same span and double it. Normalize on entry.
- A write that fails must leave the next attempt something to work from: keep
  the state, retry with backoff, and let the newer state win on the next open.
- An exception inside a `Y.Doc` `update` handler (a local-storage provider
  writing to a closed connection, for example) escapes into the editor binding
  and, in CodeMirror, switches that plugin off for good. A test for this layer
  makes the persistence provider fail and then checks that the text still
  arrives.

**Editor**

- A third-party plugin that decorates whole lines will fight your own styles.
  `y-codemirror.next` marked the middle lines of a selection with a line
  decoration and wrapped the rest in marks; a fade that set `opacity: 0` on
  those classes made other people's selected text vanish for everyone watching
  (the text was intact; only its drawing was hidden). When a style is
  conditional on someone else's state, make it affect a colour, never the
  text's visibility.
- An HTML tag pair is a bad inline format for Markdown: it ignores the
  delimiter pairs around it and can cross them. A delimiter pair resolved by
  the parser nests and cannot cross.
- A flat tokenizer for table cells shows raw markers for any nested format.
  Anything a cell can contain needs the nested tree, and the read-back of a
  rich cell has to keep every format, or the first keystroke strips them.
- A line of dashes under a paragraph is a Markdown underline-style heading, so
  typing a single `-` re-parsed the whole paragraph as a heading. The editor's
  parser drops that heading form; Reading mode still renders it.
- jsdom does not reproduce `contenteditable`, focus, selection or layout. A
  green unit test proves little here; look in a real browser.
- A test that types instantly passes on code that fails at human speed. Tests
  for input handling need a pause between keystrokes.
- Hidden markup needs atomic ranges, or the caret ends up inside it and Enter
  splits a link in half.
- Third-party editor styles are often more specific than yours. Check the
  computed value, not the rule you wrote.
- Input methods (emoji panel, dead keys, phone keyboards) compose text in
  steps that a plain key handler never sees. Keys pressed during composition
  belong to the composition; test with real composition events, not inserted
  text.

**Markdown**

- A directive parser claims every colon in prose. Times, ratios and ports go
  through it; undeclared inline directives must be returned as the original
  text.
- Do not rewrite absolute asset paths as if they were relative.
- A CSS list marker inside a block-level item (a loose list wraps item text in
  a paragraph) becomes a line of its own. Hang the marker outside the item.
- `:status[...]` is the one inline directive Folio declares; the rule above
  still applies to every other `:name` in prose.

**Server**

- A tree importer that writes to the "root" of a space writes onto the space's
  home page. Choose the destination so that it cannot clobber or hide a page
  that exists; when in doubt, make a folder of its own and update that in
  place on re-import.
- An anonymous caller is a different kind of caller, not a user with fewer
  rights. Model it as a policy that has to be asked explicitly (a set of
  readable ids) instead of a role, so that a new route cannot be public by
  forgetting a check.
- A session cookie belongs to one host. A site on another host or domain is
  anonymous by construction; do not try to share the cookie across hosts.
- Anything that spends someone's money (a shared AI key) must show whose key is
  in use, and the order in which keys are tried has to live in one function.
- Foreign front matter belongs to other tools. Merge only your own keys, parse
  the result again and check that nothing else moved; a rewrite from parsed
  data is the fallback, never the first move.
- Do heavy work after the port is open, never before. A scan that throws
  during startup takes the whole instance down with no way to see why.
- Do not turn "every file I read failed" into "system failure": with one
  pathological file left to read, it fires every time.
- When production misbehaves, first make the cause visible over HTTP.
- PostgreSQL limits a text-search vector to 1 MB. Cap what goes into it.
- Partial clones fetch blobs during merge and history too, so those need the
  same credentials as fetch and push.
- A health endpoint that checks the process only is green while the database
  is down.
- Every download or export response needs an explicit `Cache-Control`, and
  `no-store` for anything built from live data. A CDN such as Cloudflare caches
  by file extension (`.pdf`, `.docx`) and ignores that the route is
  authenticated, so without the header every export after the first is stale.
- Do not pace every refresh. Throttling all of them delayed the last change
  of a burst; only intermediate progress refreshes may be spaced out. Measure
  the interval from the start of an API call, not from when it returns.

**Front end and deployment**

- Keep long popover lists internally scrollable and keep their persistent
  actions outside the scroll area. Scroll events from inside a menu must not
  be mistaken for page scroll and close it.
- A missing chunk after a deployment must be a real 404, not `index.html`
  with status 200, and the client should reload once when it sees it.
- A browser remembers a failed dynamic import for the life of the document.
  Retrying means reloading the page.
- Content-hashed assets should be cached as immutable; without that an
  offline tab has nothing to work with.
- A query library may pause requests when the browser reports offline.
  Offline creation needs requests that run regardless.
- The development proxy may break WebSockets. Check collaboration against the
  server port directly.
- Panels inside a container with hidden overflow get clipped whatever their
  z-index. Render them in a portal with fixed positioning.
- Dependency advisories: first try a lock-file update (`npm update <pkg>`), then
  a direct bump, and only then `overrides` in `package.json`. The overrides in
  place (`nanoid`, `katex`, `shell-quote`, and `argparse` inside `gray-matter`'s
  `js-yaml` 3) exist because a parent pins an old range or no fix exists; drop
  each one when its parent catches up and check `npm ls <pkg>` shows no
  `invalid`. `gray-matter` needs `js-yaml` 3 (`safeLoad`), so it cannot simply
  be pointed at 4. Fastify's own `@fastify/proxy-addr` accepts a mis-written
  IPv4-mapped trust subnet the same way as the `proxy-addr` advisory describes;
  keep `TRUST_PROXY` values in plain IPv4 or full IPv6 form.

**Configuration**

- `docker-compose.yml` lists the app's environment variables one by one, so a
  setting that is read in `server/` and documented but not listed there never
  reaches the container: it works from source and silently does nothing under
  Compose (`TRUST_PROXY` and `FOLIO_DEMO_*` were like that). A new setting goes
  into the compose `environment:` block as `${NAME:-}`, into `.env.example` and
  into the table in `docs/INSTALL.md`. Compose then passes an empty string, so
  the server must read an empty value as unset (`||`, or `?? ''` plus a check
  for empty), never `Number(process.env.X ?? 2)`, which turns an empty string
  into 0. A setting whose empty string means something else (`EXPORT_PDF_*`)
  is left out of the compose file on purpose.

**Process**

- Two agents in one working tree share one branch. One of them will commit on
  top of the other's work.
- An import that requests only the rendered view of a page cannot see what
  the source system failed to render.
- When a source has many kinds of content, fix the importer in order of how
  many pages each kind affects.

## Known gaps

**Clustering (#39 stages 2 and 3)**

- `active-active` mode is experimental; graduating it to production support,
  cross-pod `/events` notification fan-out, and shared public-site host cache
  invalidation are deferred to Stage 4.
- Rotating `FOLIO_SECRET` in cluster mode requires stopping all pods first.
- For files larger than 4 MiB, recovery uses Git `HEAD` only when its bytes
  match the recorded generation hash. If the accepted bytes are unavailable,
  the guarded read fails with 503 and the repair stays pending. Restore the
  matching bytes from backup before retrying.

**Product**

- GitHub and GitLab show `++underline++` and `:status[...]{color=…}` as written;
  only Folio renders them. Status tags degrade to readable text, underline to
  the text between plus signs.
- The conversion of old `<ins>`/`<u>` underline to `++` exists as a function
  (`web/src/editor/underline-migrate.ts`) with no runner in the application:
  old pages keep rendering underlined without it.
- `{{title}}` is substituted only in documents, not in the text of data tables
  or forms. The subpages of a template appear only in the Templates section
  tree, nowhere else.
- A child page cannot be opened wider than its restricted parent; a page moved
  out from under a restricted page is open to its space again.
- Group sync runs at sign-in only: a change at the provider reaches Folio at
  the person's next sign-in (SCIM is immediate). Entra ID's overage (too many
  groups for the token) is not resolved through Graph. Groups do not nest.
- SAML: no encrypted assertions, no signed requests, no single logout. SCIM is
  the subset providers use (no bulk, sort, ETag). No LDAP.
- Audit entries are written without waiting and never pruned; actions such as
  ordinary page edits are not audited.
- The assistant supports one provider. One agent per space.
- Forms do not follow later changes to the table's columns.
- Data tables have one manual row order, shared by every view: there is no
  per-view card order, and the grid has no row drag handle (Kanban only). A
  server rolled back to 0.4.14 or older reads a reordered room in its physical
  array order and rewrites the file in that order (the order is in Git history).
  REST/MCP cannot move rows of a table without an id column (`rowIds: none`).
- File pages have no share links and no search by content. Their version
  history lists, downloads and restores versions; the compare view shows a
  version as a preview without change marks, and an Office version has no in-browser preview in the history
  panel (only a download; a PDF is previewed).
- Moving or renaming a page rewrites `[text](path)` links and images, but not
  HTML tags or reference-style links.
- Offline mode does not cover data tables, forms, uploads or templates.
- Reactions exist on whiteboard shapes only, not on documents, tables or
  comments, and live in the database, not in the board's file or in Git.
- The "Not saved" badge reports that the server has not confirmed the latest
  edits; it cannot tell a dropped connection from a role that does not allow
  editing, so its hint mentions both.
- Assets are not carried along when a space's repository is moved.
- Compare: five columns at most; highlighting is block by block, so a moved
  paragraph shows as changed, a very large page is skipped, and only version
  columns are marked. The collected list is per browser; the link is how it is
  shared.
- Artifacts: no JSX or TSX runtime, no comments, no version list in the interface
  (Git has them); the Claude API inside a page is a stub and network calls are
  blocked; search sees the visible text of the entry page, not what scripts draw;
  claude.ai and Cursor share links are not fetched (publish over MCP instead).
- OAuth: a consent address longer than 1024 characters is not kept through
  single sign-on, so the person repeats "Connect"; its rate limits live in
  process memory, not Redis;
  a client's metadata document is cached for an hour; no connector has been
  tried live from claude.ai or ChatGPT.
- Public sites: Folio generates no `robots.txt` or sitemap and does not mark
  the pages `noindex`. Only downloads and Ask Folio AI are rate limited; public
  search and the other read routes have no per-address limit. The limits and the
  host cache are in process memory, so several processes behind one address
  need a shared (Redis-backed) limiter and a way to invalidate the cache.
  "Sign in" on a site leads to the main host. The `.agent` rules of a space
  reach the prompt of public Ask runs, so a visitor may get them paraphrased.
- Spaces inside a product repository: a rename made outside Folio in Git is
  matched to its page by file size (as for PDF and Office files), and a
  Confluence import into such a space still writes `id`s.
- Folio runs as one server process. Real-time rooms and sockets live in that
  process, so several processes behind one address need a deliberate design.
- A space deleted before its trash snapshot recorded the agent mode comes
  back in direct mode.
- A space restored as `<slug>-restored` keeps the remote URL without a token
  and cannot sync with a private remote until a space administrator sets one
  ("Replace access token", `PUT /api/spaces/:space/git/token`). Once it has
  one, it and a recreated original space can both push to the same branch.
- After upgrading, the boot backfill records trash leftovers of older versions
  under their slug (`deleted_by` and `payload` NULL), except pages whose space
  was deleted after them while a newer space of that slug is alive, which stay
  on disk and are logged at each boot.
  Rows recorded by earlier versions stay: the first operator query under
  "Trash and space slugs" lists those older than the live space.
- At startup, a directory under `data/repos` without a space row becomes a
  space unless it is empty or its name starts with a dot: a non-empty
  directory left by an interrupted clone, or a dropped-in folder or vault
  with a non-canonical name, is still registered.

**Defects**

- Many server test suites still delete into the checkout's `data/.trash`. A
  vitest `setupFiles` pointing `__setTrashRootForTests` at a temporary
  directory under `data/` would fix them all at once (a root on another
  filesystem fails the move with `EXDEV`).

- Dark theme: the data-table grid stays white and column headers are hard to
  read.
- Export to PDF and DOCX does not render callouts or Mermaid diagrams.
- The default view of a new data table is named in Ukrainian whatever the
  user's language is.
- Nested collapsible sections may not collapse in Live edit.
- On Android the keyboard uses `EditContext`, and composition events may not
  reach the editor, so text typed right under a table can still stick to it.
- `/api/health` reports the process only, not the database.
- A temporary file left in `data/assets` by a crash mid-upload is never swept
  (only space scans remove orphans); the next upload of the same bytes still
  writes the full file. Without hard links, repo uploads reserve each name
  with an empty directory before renaming. A crash can leave a reservation
  behind, so the next upload skips that name.

**Not verified**

- Whiteboard editing and the quick switcher with an open keyboard on a real
  phone.
- Automatic HTTPS with a real domain (checked with a local certificate).
- The install kits on their platforms (only plain Docker Compose and Coolify have been run end to end; Folio's own production runs on Coolify).

**Languages**

- The interface ships in English, Ukrainian, Korean, Japanese, Spanish, Brazilian Portuguese, French and German. Which languages a build has
  is decided by the bundle files that exist (`web/src/*/i18n/<code>.json`,
  `server/i18n/<code>.json`, `web/src/emoji/keywords/<code>.ts`,
  `web/src/editor/emoji-aliases/<code>.ts`). New locales also need to be accepted
  by the shared language schema and the users.lang database constraint, and
  mapped to an Excalidraw locale when its code differs. Migration 066 adds
  Korean without rewriting existing preferences, and migration 068 does the same
  for Japanese, and migration 069 (`069_user_lang_es_pt_fr.sql`) for Spanish (`es`), Brazilian Portuguese (`pt`; the
  file code is `pt` because `toUiLanguage()` maps browser tags by their first two letters), and migration 080 (`080_user_lang_de.sql`) for German; the Docker image includes Noto CJK fonts for Korean, Chinese and
  Japanese PDF export. Existing language defaults and browser
  detection remain in place.
- Spanish, Portuguese and French bundles carry a `_many` twin of every `_other` plural key
  (i18next does not fall back from the CLDR `many` category, so 1,000,000 would show
  the raw key); the bundle test allows these extra keys.
- Korean, Japanese, Spanish, Portuguese, French and German are also wired into starter templates, palette labels, writing-rules
  feedback and Excalidraw's offline locale cache.
- Code, comments, tests and the assistant's prompts are in English. Tests run
  in English; a test that needs language-specific text lives in a file of its own.

## Before a release

```bash
npm run typecheck
npm run build
npx vitest run <the files you touched>
```

Then start the whole stack from a clean checkout with `docker compose up -d`,
create the first account, a space and a page, and open the page in two tabs.
If the change touched publishing, make a space public and open
`<PUBLIC_URL>/public/<space>` in a private window: the tree, a page, search and
a data table must work, and a locked page must answer "not found".
If the change touched the Dockerfile, migrations or environment variables,
check it in the built container, not only on the development machine.
