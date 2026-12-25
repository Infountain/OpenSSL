[Learning hub](README.md) / Board worksheet

# From laptop to development board

Use a spare development board with a documented recovery procedure and a simulated load. Keep motors disconnected. Record the exact board revision, bootloader, firmware commit, compiler flags and memory map. Keep device secrets out of logs. Mark untested rows **open**.

## Build a verification record

| Stage | Design question | Evidence to collect |
|---|---|---|
| Manufacturing | Who provisions the release verification key? | Provisioning record with public key fingerprint and board identity |
| Boot | What verifies the first mutable instruction? | Boot chain diagram and documented ROM behavior |
| Flash layout | Can both images and metadata coexist? | Linker map, erase boundaries and reserved space |
| Runtime | Can a network task write boot metadata? | Memory protection unit regions and permitted RTOS task privileges |
| Key storage | Which operations can the hardware security module perform? | Key handle permissions, rotation procedure and failure behavior |
| Connectivity | How does the device verify the update server? | Trust anchors, identity checks, clock source and certificate renewal plan |
| Availability | How long does verification block control work? | Worst observed latency, stack high-water mark and watchdog margin |
| Maintenance | Who responds when a dependency changes? | Software bill of materials, component versions and named owner |
| Retirement | What happens to device identity after resale? | Credential revocation and secure erase record |

### Worked flash budget

A board has 512 KiB of flash. Reserve 48 KiB for boot code and 16 KiB for metadata. Two equal slots get (512 − 48 − 16) / 2 = **224 KiB each**. If headers and trailers occupy 4 KiB per slot, the payload ceiling is **220 KiB**. A 222 KiB application fails this budget. Check actual erase alignment and scratch space before adopting the layout.

### Record one decision

Copy this block for each requirement. Use the [power-loss exercise](COURSE.md#6-plan-for-power-loss) as the first case.

```text
Requirement and owner
Board revision and software versions
Initial slot states and version floor
Event under test
Expected boot target and maximum recovery time
Observed target, elapsed time and evidence location
Result (pass / fail / open)
Remaining assumptions and next action
```

## Read with a question in mind

- [NIST SP 800-193](https://csrc.nist.gov/pubs/sp/800/193/final) — Which controls protect firmware, detect changes and support recovery?
- [MCUboot design](https://docs.mcuboot.com/design.html) — How does the selected upgrade mode handle an unconfirmed image?
- [Zephyr memory protection](https://docs.zephyrproject.org/latest/kernel/usermode/memory_domain.html) — Which threads share access to a partition?
- [TLS 1.3](https://www.rfc-editor.org/rfc/rfc8446.html) — Where does endpoint authentication happen?
- [Uptane](https://uptane.org/) — How do repository roles and ECU responsibilities differ in a vehicle update system?
- [AUTOSAR Classic Platform](https://www.autosar.org/standards/classic-platform) — Find the SecOC specification for your release and identify who supplies freshness values.
- [ISO/SAE 21434](https://www.iso.org/standard/70918.html) — Which lifecycle activities would use the evidence you gathered? The full standard may require purchase.

These exercises support learning. A completed worksheet alone cannot establish compliance or readiness for vehicle deployment.
