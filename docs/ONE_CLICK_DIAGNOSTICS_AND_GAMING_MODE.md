# One-click diagnostics and gaming mode

## Full PC diagnostics

The home screen's **Полная проверка ПК** action starts the existing local diagnostics:
- system and process snapshot;
- 30-second process monitoring and behavior heuristics;
- installed application inventory;
- startup inventory;
- Windows tasks, services and drivers inventory (read-only);
- Windows System/Application/Security event-log audit (where access permits);
- NEXUS AV scan of the current user's profile directory.

Results are displayed in their existing sections. The scan uses the locally installed NEXUS signature set and heuristics; it is not a guarantee that every malware family will be detected. A clean result must not be presented as proof that the PC is virus-free. Access-denied items are reported/skipped rather than forcibly opened.

Application removal remains a separate explicit user action. NEXUS starts the registered uninstaller only after the user selects applications and confirms. It does not silently remove programs, startup entries, services, drivers, or Windows components.

## Gaming mode

The home screen's **Игровой режим** action switches the active Windows power plan to the built-in High Performance scheme (SCHEME_MIN). Before switching, NEXUS records the active scheme GUID in memory. Turning the mode off restores that exact scheme. Closing NEXUS while the mode is enabled also attempts to restore the previous scheme.

The mode deliberately does not:
- set CPU process priority to Realtime;
- disable Windows services, security features, updates, or startup applications;
- edit registry gaming tweaks or GPU driver settings;
- overclock CPU/GPU or alter voltage/fan limits.

This is a reversible baseline power-plan change, not a promise of higher FPS. The actual effect depends on hardware, cooling, drivers, game engine, and current power configuration. It cannot remove a CPU/GPU bottleneck or guarantee elimination of stutter. Performance should be measured in the same game and scene before and after the change.
