# landrun spike notes — 2026-11-29

Binary: v0.2.0 static (landrun-linux-amd64), sha256-verified vs release
SHA256SUMS. Machine: fedora-ws, kernel 7.3.6-fc44.

## Conclusions (feed Tasks 3–6)

1. **Flow 1 viable.** Denied reads fail with output that names the path:
   `head: cannot open '/home/leopu/.ssh/id_ed25519_ansible.pub' for
   reading: Permission denied` — exit 1.
2. **ABI line** (exact format for parsing):
   `[landrun:debug] 2026/11/29 21:25:37 Detected Landlock ABI v11`
   → parse `/Detected Landlock ABI v(\d+)/`. fedora-ws = v11 (netTight);
   PVE CTs expected v5 (kernel 6.8 → TCP-only net-off).
3. **/dev/null writes are denied by default** — `echo hi > /dev/null`
   fails EACCES under narrow grants. Policy MUST include
   `--rw /dev/null,/dev/shm`. (Plan/spec said `--ro /dev`: corrected by
   this spike — ledgered as T3 ruling.)
4. **DNS needs `--unix /run/systemd/resolve`** on systemd-resolved hosts:
   NSS "resolve" talks varlink over a pathname UNIX socket, restricted by
   Landlock ABI v9 independently of `--unrestricted-network`. Without it:
   `curl: (6) Could not resolve host` even with unrestricted network.
   With it: `HTTP/2 200`. Use with `--ignore-missing` (no nscd on Fedora).
5. **Env passing works**: `--env PATH --env HOME` → visible in `env`;
   unpassed vars silently absent. Whole-env = one `--env KEY` per key.
6. **Net OFF verified**: without `--unrestricted-network`,
   `curl -I https://example.com` → exit 7 (TCP blocked), on ABI v11
   UDP/DNS also blocked. Net ON (flag + `--unix` rule) fully works.
7. **Optional-path failure mode**: landrun aborts the whole sandbox if a
   named path doesn't exist → always pass `--ignore-missing`.

## Validated invocation shape (base for policy.ts)

```
landrun --ignore-missing \
  --unrestricted-network \
  --unix /run/systemd/resolve \
  --rwx <cwd>,/tmp,/var/tmp,~/.pi,~/.local \
  --ro /etc,/usr/share,/proc,/sys \
  --rw /dev/null,/dev/shm \
  --rox /usr,/bin,/sbin,/lib,/lib64 \
  --add-exec \
  --env <KEY>… \
  -- <shell> -c <command>
```
