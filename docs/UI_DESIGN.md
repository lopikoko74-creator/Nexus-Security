# NEXUS Security interface design

## Visual direction
A restrained dark security console: near-black canvas, layered blue-gray surfaces, mint accent for primary actions, amber for caution and red for high-risk states. Native Windows/WPF resources only; no remote fonts, web views, telemetry or third-party UI packages.

## Shared design system
- Centralized colors and brushes in src/NEXUS.Security.App/Themes/SecurityTheme.xaml.
- Rounded button chrome with hover, pressed, disabled and keyboard-focus states.
- Consistent tab spacing and selected-state accent.
- Shared DataGrid row height, selection, alternating rows, headers and gridlines.
- Shared styling for text inputs, checkboxes and progress bars.

## Existing functionality
The visual foundation preserves existing named controls, event handlers, bindings and diagnostic pages. The next UI stage is a redesigned application shell and dashboard connected to real service results, followed by responsive navigation and contextual status cards.

## Safety and accessibility
Status meaning is not conveyed by color alone. Existing labels and warnings remain visible. Destructive operations retain their confirmation flows. Heuristic findings must never be presented as confirmed malware.
