# grow-pipe

Covert cross-process data transfer via SEC_RESERVE section commit propagation.

## Mechanism

Creates a pagefile-backed section with `SEC_RESERVE` and maps `ViewShare` views into both the local and target process.  Pages committed locally with `NtAllocateVirtualMemory(MEM_COMMIT)` propagate automatically to the target's view -- an undocumented cross-process behavior of `SEC_RESERVE` sections.  Data written to the local view is immediately readable from the target's view through shared physical pages.

**API sequence:**

1. `NtCreateSection` -- `SEC_RESERVE`, pagefile-backed, `PAGE_READWRITE`
2. `NtMapViewOfSection` -- local `ViewShare` mapping (entire view `MEM_RESERVE`)
3. `NtOpenProcess` -- target PID with `PROCESS_VM_OPERATION` (0x0008)
4. `NtMapViewOfSection` -- remote `ViewShare` mapping into target
5. `NtAllocateVirtualMemory` -- local `MEM_COMMIT` on own view (propagates to target)
6. `memcpy` -- write data to local view (pure memory operation)

## ETW-TI Events

| Event | API | Status |
|-------|-----|--------|
| Section object creation | NtCreateSection | Fires (low signal for pagefile-backed) |
| MapViewRemote | NtMapViewOfSection (target) | Fires (lower priority than ALLOCVM/WRITEVM) |
| ALLOCVM_REMOTE | -- | **Not generated** |
| WRITEVM_REMOTE | -- | **Not generated** |
| PROTECTEXECVM | -- | **Not generated** |
| IRP_MJ_WRITE | -- | **Not generated** (no file I/O) |
| IRP_MJ_READ | -- | **Not generated** |
| Pipe/socket events | -- | **Not generated** |

## Kernel Callbacks

| Callback | Trigger | Notes |
|----------|---------|-------|
| ObRegisterCallbacks | NtOpenProcess (0x0008) | Low signal -- VM_OPERATION only, no VM_WRITE |
| PsSetCreateProcessNotifyRoutine | -- | Not triggered |

## Handle Access Masks

| Handle | Mask | Value |
|--------|------|-------|
| Section | SECTION_MAP_READ \| SECTION_MAP_WRITE | 0x0006 |
| Process | PROCESS_VM_OPERATION | 0x0008 |

## Build

```
make            # produces grow_pipe.x64.o
make verify     # checks for DFR symbols, CRT helpers, strings
make test       # standalone test exe
make clean
```

Requires `x86_64-w64-mingw32-gcc`.

## Usage

```
bof_exec grow_pipe.x64.o <target_pid:int> <data:binary>
```

Output: `OK 0x<address> <bytes>` -- the address is in the target's address space.  The receiver reads `<bytes>` starting from that address.

## OPSEC

- All APIs resolved via PEB walk + DJB2 hash (zero string residue)
- All syscalls via Hell's Hall SSN resolution + indirect syscall gadget
- Return-address spoofing via spoof.h trampoline on all calls
- Process handle: PROCESS_VM_OPERATION only (0x0008), no VM_WRITE
- Section handle: SECTION_MAP_READ | SECTION_MAP_WRITE (0x0006)
- Memory type: MEM_MAPPED (0x40000), not MEM_PRIVATE
- Strict W^X: PAGE_READWRITE only (data transfer, no execution)
- Handle cleanup on all paths including errors
- Remote view cleanup on error (NtUnmapViewOfSection on target)

## Detection Logic

| Detection Vector | Rule / Logic | Applies | Notes |
|-----------------|-------------|---------|-------|
| Sigma `sysmon_process_access` (ID 10) | NtOpenProcess with PROCESS_VM_OPERATION from non-system caller | Yes | Low signal alone -- VM_OPERATION without VM_WRITE is common for legitimate queries |
| ETW-TI `MapViewRemote` | Cross-process NtMapViewOfSection with ViewShare on pagefile-backed section | Yes | Primary detection surface; correlate with preceding NtCreateSection(SEC_RESERVE) |
| Sigma `sysmon_create_remote_thread` (ID 8) | Remote thread creation | No | Not triggered -- no threads created |
| Sigma `sysmon_access_process` (GrantedAccess) | Access mask includes VM_WRITE (0x0020) or ALL_ACCESS | No | Only VM_OPERATION (0x0008) requested |
| Memory scanner (Moneta/vmemscan) | MEM_MAPPED region in target with no backing file | Partial | Section is pagefile-backed MEM_MAPPED -- less anomalous than MEM_PRIVATE but detectable if scanner checks section type |
| Elastic kernel ETW call stack | Stack frames from non-image-backed memory at syscall boundary | Yes | Structural BOF limitation -- call frames originate from MEM_PRIVATE heap |
| ObRegisterCallbacks | Process handle creation callback | Yes | Fires for NtOpenProcess; EDR kernel driver inspects DesiredAccess |
| Minifilter IRP correlation | IRP_MJ_WRITE / IRP_MJ_CREATE sequences | No | Zero file I/O -- no minifilter events |
| Behavioral correlation | Alloc+Write+Thread sequence | No | No ALLOCVM_REMOTE, no WRITEVM_REMOTE, no thread manipulation |


## Disclaimer

This tool is provided for authorized red-team engagements and security research only. Unauthorized use against systems you do not own or have explicit written permission to test is prohibited. The author assumes no responsibility for misuse or damage caused by this software.

## License

MIT, see [LICENSE](LICENSE).
