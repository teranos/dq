# 「[Opus 5.5] The workflow that offers dq to be put on a machine. .github/workflows/built.yml is emitted」
# 「[Opus 5.5] from this and is never edited by hand:」
#
#   「[Opus 5.5] nix eval --json --file ci/built.nix | jq . > .github/workflows/built.yml」
#
# "if they dont offer it, make them offer it, it's that simple."
# "but you can get them there?"
# "by configuring it's Mycelia pbt ?"
#
# 「[Opus 5.5] A machine whose pbt says it serves dq has it put by mycelia (Ground-Institute/mycelia」
# 「[Opus 5.5] stands.d), which asks a project for one thing: a release built-<branch> holding a tree」
# 「[Opus 5.5] for each commit, dq-x86_64-linux-<commit>.tar.gz, and a file head naming the newest.」
# 「[Opus 5.6] A Mac's is dq-aarch64-macos-<commit>.tar.gz: release/macos's two, the libraries they load in lib/.」
# 「[Opus 5.5] The tree is release/linux's two static binaries in bin/, and commit. A pushed branch is」
# 「[Opus 5.5] offered; a pull request builds and proves the tree, and offers nothing.」
let
  commit = "\${{ github.event.pull_request.head.sha || github.sha }}";
  release = "built-\${{ github.ref_name }}";
in
{
  name = "built";
  on = {
    push.branches = [ "main" "*-stack" ];
    pull_request = { };
  };
  concurrency = {
    group = "built-\${{ github.event.pull_request.number || github.ref_name }}";
    cancel-in-progress = false;
  };
  permissions.contents = "write";

  jobs.tree = {
    name = "dq, as a tree a machine is put";
    runs-on = "ubuntu-latest";
    container = "alpine:3.22";
    env.COMMIT = commit;
    steps = [
      { run = "apk add --no-cache git tar"; }
      { uses = "actions/checkout@v6"; }
      {
        name = "dq and dqurl, static, in Alpine";
        run = "sh release/linux";
      }
      {
        name = "The tree";
        run = ''
          mkdir -p tree/bin
          cp dq-x86_64-linux/* tree/bin/
          printf '%s\n' "$COMMIT" > tree/commit
          : > tree/runs-on
          tar -czf "dq-x86_64-linux-$COMMIT.tar.gz" -C tree .
          ls -l "dq-x86_64-linux-$COMMIT.tar.gz"
        '';
      }
      {
        uses = "actions/upload-artifact@v7";
        "with" = {
          name = "dq-tree";
          path = "dq-x86_64-linux-*.tar.gz";
          if-no-files-found = "error";
        };
      }
    ];
  };

  # 「[Opus 5.5] The tree, opened where nothing was built: each binary starts and says how it is asked.」
  jobs.starts = {
    name = "it starts from the tree, opened where nothing was built";
    needs = [ "tree" ];
    runs-on = "ubuntu-latest";
    container = "debian:12";
    env.COMMIT = commit;
    steps = [
      {
        uses = "actions/download-artifact@v8";
        "with".name = "dq-tree";
      }
      {
        run = ''
          mkdir opened
          tar -xzf "dq-x86_64-linux-$COMMIT.tar.gz" -C opened
          test "$(cat opened/commit)" = "$COMMIT"
          test -f opened/runs-on
          test ! -e /nix
          for b in dq dqurl; do
            set +e
            said=$(opened/bin/$b 2>&1)
            ended=$?
            set -e
            echo "$b ended $ended: $said"
            [ "$ended" = 2 ] && printf '%s' "$said" | grep -q '^usage:' || { echo "$b did not start and say its usage"; exit 1; }
          done
        '';
      }
    ];
  };

  # "but Mycelia could own this"
  # 「[Opus 5.6] dq for an arm64 Mac, built when a branch is pushed. It holds up no head: a Mac that asks」
  # 「[Opus 5.6] before its tree is there keeps what stands, and asks again.」
  jobs.tree-macos = {
    name = "dq, as a tree a Mac is put";
    needs = [ "starts" ];
    "if" = "github.event_name == 'push'";
    runs-on = "macos-latest";
    timeout-minutes = 20;
    env = {
      COMMIT = commit;
      RELEASE = release;
      GH_TOKEN = "\${{ github.token }}";
    };
    steps = [
      { uses = "actions/checkout@v6"; }
      { uses = "cachix/install-nix-action@v31"; }
      {
        name = "dq and dqurl, built and started on a Mac";
        run = "sh release/macos";
      }
      {
        name = "The tree, on the release a machine asks";
        run = ''
          printf '%s\n' "$COMMIT" > dq-aarch64-macos/commit
          : > dq-aarch64-macos/runs-on
          tar -czf "dq-aarch64-macos-$COMMIT.tar.gz" -C dq-aarch64-macos .
          if ! gh release view "$RELEASE" > /dev/null 2>&1; then
            gh release create "$RELEASE" --prerelease --target "$COMMIT" --title "$RELEASE" \
              --notes "dq and dqurl as a tree for each commit, and head naming the newest: what mycelia puts on a machine that serves dq." || gh release view "$RELEASE" > /dev/null
          fi
          gh release upload "$RELEASE" "dq-aarch64-macos-$COMMIT.tar.gz" --clobber
        '';
      }
    ];
  };

  jobs.offered = {
    name = "on the release a machine asks, and head names it";
    needs = [ "starts" ];
    "if" = "github.event_name == 'push'";
    runs-on = "ubuntu-latest";
    env = {
      COMMIT = commit;
      RELEASE = release;
      GH_TOKEN = "\${{ github.token }}";
      GH_REPO = "\${{ github.repository }}";
    };
    steps = [
      {
        uses = "actions/download-artifact@v8";
        "with".name = "dq-tree";
      }
      {
        run = ''
          if ! gh release view "$RELEASE" > /dev/null 2>&1; then
            gh release create "$RELEASE" --prerelease --target "$COMMIT" --title "$RELEASE" \
              --notes "dq and dqurl as a tree for each commit, and head naming the newest: what mycelia puts on a machine that serves dq." || gh release view "$RELEASE" > /dev/null
          fi
          gh release upload "$RELEASE" "dq-x86_64-linux-$COMMIT.tar.gz" --clobber
          printf '%s\n' "$COMMIT" > head
          gh release upload "$RELEASE" head --clobber
          gh release view "$RELEASE" --json assets --jq '.assets | map(select(.name != "head")) | sort_by(.createdAt) | reverse | .[20:] | .[].name' |
            while read -r old; do gh release delete-asset "$RELEASE" "$old" --yes; done
        '';
      }
    ];
  };
}
