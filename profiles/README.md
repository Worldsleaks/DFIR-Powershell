# Acquisition profiles and resource controls

Both collectors accept Quick, Standard (default), Deep, with explicit overrides. Neither profile silently enables browser history or process command lines. Windows command lines now require explicit `-IncludeCommandLines`; service configuration and task arguments may still contain sensitive data. Use a protected destination and authorized acquisition scope.

| Profile | Linux artifact / total | Windows artifact / total | Collection deadline | Log window |
|---|---|---|---|---|
| Quick | 4 / 64 MiB | 16 / 64 MiB | 2 min | 12 hours (bounded) |
| Standard | 16 / 256 MiB | 128 / 512 MiB | 10 min | 48 hours |
| Deep | 64 / 1024 MiB | 512 / 2048 MiB | 30 min | 168 hours |

Linux streaming limits cap collected bytes (metadata, ZIP, command stderr and finalization overhead excluded). External commands inherit the deadline; SIGINT/SIGTERM request cancellation, partial outputs are retained and final sealing is attempted. Slow filesystem reads and finalization may outlast the deadline. Windows byte limits are **soft stop targets** checked between collectors: a native EVTX export or cmdlet may exceed a limit before returning, and the original output is retained rather than truncated. Windows `-CancelFile` checks an operator-chosen external sentinel file between collectors and during the final control check. A native command may delay cancellation; abrupt process termination cannot guarantee sealing. The sentinel is never created or deleted by ArtifactHog. Use an approved destination with enough space, not a hard disk quota substitute. Exit 2 indicates partial collection; consult status CSV. Finalization is separate from collection budgets.

Linux: `--profile quick --max-duration 2m --max-total-mib 64`. Windows: `-Profile Quick -MaxDurationSeconds 120 -MaxTotalMiB 64 -CancelFile E:\\stop-acquisition.flag`. Windows event logs use a bounded lookback via `-EventLogHours`; opt-in history remains explicit. This is a release candidate, not an enterprise reliability certification.


## Enterprise incident workflow (3.19)

See the [Enterprise operator guide](../analyst/ENTERPRISE_GUIDE.md) for additive incident profiles, verified multihost AI export, limits, and native validation scope.
