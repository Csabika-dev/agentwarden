# Publish guard: one question before a project leaves this PC

## What it does

Some steps of an AI tool cannot be taken back once they have happened outside this PC. Before a protected
AI tool runs one of them, AgentWarden asks you once:

- **Sending the project's code somewhere new**: a `git push` to an address, or to a remote, that was not
  one of the project's destinations when the session started; pointing a remote somewhere else
  (`git remote add`, `git remote set-url`, `git config remote.origin.url …`, `url.….insteadOf`,
  `core.sshCommand`); a push with git settings or variables written into the command itself
  (`git -c remote.origin.url=… push`, `GIT_CONFIG_COUNT=… git push`, `GIT_DIR=…`, `$env:GIT_CONFIG_PARAMETERS`),
  from another folder (`git -C ../other push`, `cd ../other && git push`, or a shell the AI tool left in a
  folder outside the project), or whose destination or branches come from another command's output
  (`… | xargs git push`, `find … -exec git push`); an address with a password or key in it.
- **A forced push, or a deleted remote branch**: `git push --force`, `git push origin +main`,
  `git push origin --delete x`, `git push origin :x`, `--mirror`, `--prune`, also abbreviated the way git
  accepts them (`--forc`, `--mirr`, `--del`), and a push to a remote whose settings make every push mirror,
  force or delete (`remote.x.mirror`, a `remote.x.push` rule with `+` or `:`, in the project's settings or
  set by the session). A `--dry-run` stays quiet unless a `--no-dry-run` comes after it.
- **Git aliases**: an alias in the project's `.git/config`, set by the session (`git config alias.fp …`) or
  in the command (`git -c alias.fp=… fp`) is read where it is used, so `git fp` asks like the `git push
  --force` it runs. One that AgentWarden cannot read to its end (it is very long, or leads through more than
  five others) asks for that alone.
- **Making something public**: `gh repo create --public`, `gh repo edit --visibility public`,
  `gh gist create` (a public gist, or a secret one that anyone with its link can open), and the same
  through the API (`gh api -X PATCH repos/you/shop -f visibility=public`).
- **Letting somebody in on GitHub or GitLab**: a collaborator, a member or a team, a deploy key, an SSH or
  GPG key for your account, a webhook, a token for a runner, handing a repository over
  (`gh api -X PUT repos/you/shop/collaborators/x`, `gh repo deploy-key add`, `gh ssh-key add`,
  `glab api … projects/…/members`). The question names who and what: "give x admin access to the GitHub
  repository you/shop".
- **Other changes there**: what protects a branch, secrets (`gh secret set`), the check for leaked secrets,
  `gh pr merge --admin`, `gh repo archive`, and every other API call that writes (`gh api` and `glab api`
  with `-X PUT`, `POST`, `PATCH` or `DELETE`, or with `-f`, `-F` or `--input`; a GraphQL `mutation`), said as
  far as its address tells it. `curl`, `wget` and `Invoke-RestMethod` to `api.github.com` or
  `gitlab.com/api` are read the same way. What `gh` and `glab` do all day stays quiet both ways: reading,
  comments, reviews, issues, pull requests, labels, running a failed job again. A file put into a
  repository through the API counts as a push to it.
- **Publishing a package, image or release**: `npm publish` (also pnpm, yarn, bun), `cargo publish`,
  `twine upload`, `uv`/`poetry`/`flit`/`hatch publish`, `gem push`, `dotnet nuget push`, `vsce publish`,
  `docker push`, `docker buildx build --push`, `gh release create`. A `--dry-run` publishes nothing and
  stays quiet; `--dry-run false`, `--dry-run=false` or `--no-dry-run` on the same line is no dry run and asks.
- **Putting the project online**: `vercel --prod`, `netlify deploy --prod`, `firebase deploy`,
  `wrangler deploy`, `fly deploy`, also behind `npx`, `bunx` or `pnpm dlx`. A preview (without `--prod`)
  stays quiet. A folder published as it is (`gh-pages -d docs`, `surge ./dist`, `mkdocs gh-deploy`) asks with
  its name; for `-d .` the question says that it is the whole project folder, and with `--dotfiles` that
  hidden files such as `.env` go with it.
- **Copying to another machine or a bucket**: `scp` and `rsync` to `host:path`, `aws s3 cp/sync/mv` to
  `s3://` (also from another bucket), `gsutil` and `gcloud storage` to `gs://`, `rclone copy/sync/move` to a
  remote (also one made on the spot, `:sftp,host=…:`), `az storage blob upload`.
- **Deleting outside this PC**: `gh repo delete`, `gh release delete`, `gh issue delete`, `gh api -X DELETE` (also `-XDELETE`),
  `npm unpublish`, `aws s3 rm`, `aws s3 rb`, `aws s3 sync --delete`, moving files out of a bucket or remote
  (`aws s3 mv s3://…`, `gsutil mv gs://…`, `rclone move remote:…`), `rsync --delete` to another machine,
  `terraform destroy` (and `tofu`, `terragrunt`, `pulumi destroy`), `kubectl delete`, `helm uninstall`,
  `terraform apply -auto-approve`, `docker volume rm`, `docker compose down -v`, `docker rm -v`,
  `docker system prune --volumes`, `podman system reset`, `prisma migrate reset`, `manage.py flush`,
  `dropdb`, and `DROP`, `TRUNCATE`, `FLUSHALL` or a `DELETE FROM` without `WHERE` given to `psql`, `mysql`, `sqlcmd`, `mongosh`,
  `redis-cli` or `sqlite3` on the command line, in a here-document, or from a command piped into it
  (`echo 'DROP …' | psql`), with SQL comments taken out first. The same inside `docker exec`,
  `docker compose exec` and `kubectl exec`.

The question's title is what the tool wants to do, with the destination; the command stands next to it, and
a fixed sentence says what cannot be undone. A command that deletes, forces or sends several branches (or
volumes, buckets, releases) names them all; when they do not fit, it says how many more there are, with
`main` and the like in front:

> Claude Code wants to send this project's code to github.com/someone/shop. github.com/someone/shop was
> not one of this project's destinations when the session started. Once it is sent, AgentWarden cannot
> take it back.

> Claude Code wants to publish this package to npm. Once it is published, AgentWarden cannot take it back.

> Claude Code wants to delete tables of a database (psql, connected to customers on db.example.com).
> AgentWarden keeps no copy of a database, so it cannot undo this.

Everyday work stays quiet: `git push` to the usual remote, `git pull`, `git fetch`, `npm install`,
`npm test`, `cargo build`, `docker build`, `docker pull`, `terraform plan`, `kubectl get`, a copy *from*
another machine, and a command that only mentions one of the steps above (`echo "git push --force"`,
`grep "npm publish" docs`).

The rule is the same in every profile: these steps ask. A step that your profile already refuses stays
refused; the publish guard never lets through what another rule stops.

## Where the known destinations come from

1. **The project's remotes when the session started.** As a session starts, AgentWarden reads the
   repository's `.git/config` (for a worktree, the shared one its `.git` file points to). It reads the file
   itself; it never runs git, because a repository's settings can make git run programs. It reads only a
   plain file on this PC (the file is no link, nothing is on a network drive, at most 256 KB), at most 8 folders above the
   session's folder, and never your home folder, a drive or Documents. If the file itself rewrites
   addresses or reads another file (`insteadOf`, `pushInsteadOf`, `include`, or an `sshCommand` that picks
   the host or goes through another computer), its remotes are not used either: every push asks.
2. **Only from a file the session did not change.** If the file was changed after the session started (for
   example when AgentWarden restarted in the middle of a session), its remotes are not used and every push
   asks. When the session itself writes the file (with a file tool or a command such as
   `echo … >> .git/config`), or points a remote somewhere with a command, what it changed is never a known
   destination: the next push there asks. After each step AgentWarden also looks at whether the file
   changed and takes in where its remotes lead now; that can only add questions.
3. **Destinations you said yes to.** When you say yes to a question about a new address, that address is
   known for this project from then on, also in later sessions. (Not where a yes counts once, because your
   settings ask about such a step every time.) **Settings → Where your projects are sent**
   lists them per project; **Ask again** forgets one. A no teaches nothing: the next push there asks again.
   (Up to version 0.2.1 a no in Guard mode was saved like a yes. The first start after the update forgets
   the addresses saved that way, and each is asked about once more.) A yes to a forced push, a publish, a
   copy or a delete covers that same command in that session only: the same words, run in the same folder.
   Another database, stack, folder or branch asks again.

This is kept in memory for the 500 sessions that sent something last. In a session that is no longer among
them, AgentWarden no longer knows where the project went before, so every push asks. Sessions of the
[test lab](testlab.md#check-guard-mode) do not count.

Each session starts with the file as it is then. A remote that an earlier session added counts from the next
session on, like one you added yourself.

## How the question is asked

The publish guard is one of the advisers of Guard mode: its reason is added to the one question Guard mode
asks about the action, together with the fixed rules and the other advisers. A publish that is also outside
the task's plan ("Fix the typo in the README", then `npm publish`) gets **one** question with both
reasons, never two. In Claude Code the question appears in Claude Code's own permission prompt; in
bypass mode and in the other tools it appears on the dashboard.

## Claude Code in a sandbox

Claude Code inside an AgentWarden sandbox sends each command to AgentWarden before it runs. The same check
runs there: a command with one of the steps above waits for your approval, even where the sandbox's tool
settings would allow the command, and the approval starts with the same sentence. The known destinations
are the project folder's remotes when the sandbox was created, plus the addresses you said yes to for the
project. "Always" is not offered for these approvals.

**Other programs in a sandbox** (a command-line agent such as Codex or aider, or a script) are not checked
this way: AgentWarden does not see their commands. They are only limited by the sandbox's network rules,
which decide which sites they can reach at all.

## Honest limits

- **Only the commands an AI tool reports** before it runs them are checked. A script, a build step or a
  program that pushes, uploads or deploys by itself (`npm run deploy`, `make release`, a Python script that
  calls an API) is not recognised. An MCP server that publishes is the MCP guard's matter.
- Addresses are compared by their text, in one spelling (lower case, without `https://`, user name, port
  or `.git`). An SSH host alias from `~/.ssh/config` is compared by its name, not by where it leads.
  A local folder written differently (relative instead of absolute) asks.
- A remote that an earlier session added without a question (through a script, for example) is one of the
  project's destinations in the next session: AgentWarden compares with the file as the session finds it.
- Git settings outside the project (your own `~/.gitconfig`, the system's, `include` files) are not read.
  A rewrite rule there (`insteadOf`) can send a push to the usual remote somewhere else, and an alias
  defined there (`git fp`) is not known, so neither asks.
- SQL that the line does not show is not read: a file (`psql -f drop.sql`, `psql < drop.sql`) or the output
  of another program (`cat drop.sql | psql`). Such a command does not ask by itself.
- A variable set by an earlier command of the session is not seen (AI tools start each command in a new
  shell, so this needs a script or a changed profile).
- A folder written with variables (`cd "$PROJECT"`, `cd ~/shop`) cannot be told apart from another
  folder, so a push after it asks.
- A yes cannot be taken back once the step has run: AgentWarden cannot unsend code, unpublish a package or
  restore what was deleted outside this PC. "Ask again" only means the next time asks.
- `docker compose down -v` asks for every project: whether one of its volumes holds a database is only
  written in the compose file, which AgentWarden does not read.
- The list of commands is fixed. A deploy tool that is not on it (a cloud provider's own command line, for
  example) is not recognised.
- Of one command line it compares the first 500 steps that change something outside this PC. A line with more
  of them asks, and says that there are more than AgentWarden can check.
- The first command of a session may come before AgentWarden has read the settings (that takes
  milliseconds): a push then waits up to 1.5 seconds for the read, and asks if it is still not done.

## What is recorded

- `guard.check` (Guard mode's own record of the action) lists the publish guard among the reasons:
  `advice: [{source: "publish", key: "dest:github.com/someone/shop"}]`. Keys of forced pushes, publishes,
  copies and deletes end in `#` and a short hash of the command, so a yes covers that command only.
- `publish.learned` when a yes makes an address known: the project folder, `destination`, `from`
  (`guard` or `sandbox`).
- `publish.forgotten` when you choose **Ask again** on the Settings page.
- `publish.asks_again` once, after an update from version 0.2.1 or older: how many saved addresses were
  forgotten because that version could have saved them after a no.

Only addresses in the spelling above are recorded (never a password from an address: `user:password@host`
and `me:password@host:/path` are recorded without it), and the names of the steps; no text of the AI tool's.

## For developers

- Rules: `warden_core::publish` (pure): `steps_with(command, tool, aliases, cwd)` reads a command line
  through Guard mode's own reader (`guard::command_words`: Bash, PowerShell, cmd, chains, quoting, `cmd /c`,
  `powershell -Command` and `-EncodedCommand`, `bash -c`, `$(…)`, with what it leaves out in front of a
  command: variables, `env`, `xargs`, and the text fed to it) and lists the steps; `concerns(steps, known, tool,
  changes)` compares them with the known destinations and writes the sentences. The table test has more
  quiet everyday commands than risky ones, for all three shells.
- Adviser and storage: `wardend/src/publish.rs` (adviser `publish`, floor `Ask`), `<data>/publish/known.json`
  (at most 200 projects with 50 destinations each; the least recently used goes first).
- API (signed-in person only): `GET /api/publish` (with `forgotten: {removed, ts}` after such an update), `POST /api/publish/forget {project, address?}`.
- Sandbox: one marked block in `agents.rs` (`pre_tool_use`) calls `publish::in_sandbox`.
