# Changelog

What changed for people who run the controller. Packages are on the
[releases page](https://github.com/UJBenda/Mikrotik-UI/releases).

## Unreleased

- **Restart windows:** an update, RouterBOOT update, Wi-Fi package or reboot ordered from the controller no longer
  floods the timeline and opens no "offline" alerts for the device and everything behind it; the timeline shows one
  event ("Update of X to 7.y – restart · N related events hidden"). A device that stays down gets its alert when
  the window ends (8–20 minutes).
- **Dangerous changes are never deployed by themselves:** a step that can cut off a switch or everything behind it
  (the uplink, the management network, a port with a switch or AP behind it, LACP, a network with clients, on a
  gateway a network's address or removal) is red in the preview. Saving no longer deploys such a change: a dialog
  shows what would be disconnected and "Deploy" unlocks only after you tick the confirmation. The change waits in
  Activity → Changes until then.
- **The safeguard also watches the devices behind:** a change is confirmed only when the switches and APs behind
  the changed device report again. If they stay silent for 2.5 minutes, the change is not confirmed and the device
  reverts it by itself; the alert and the change log say which devices went silent.
- **Fixed – the automatic revert:** a switch that cut itself off and reverted is no longer left stuck as offline; a
  device behind the change that is already marked offline still blocks the confirmation; a reverted change can no longer
  be recorded as applied; a second change waits until the first one is settled instead of deleting its revert; the
  revert of a DHCP network's address and of the isolation rules restores everything.
- **Personal RouterOS accounts:** a controller user can have a named login on the devices (WinBox, emergency), so
  the device history says who made a change instead of "admin". The role in the tenant gives the RouterOS group, the
  password is generated per tenant and only its owner can see it (Users → My accounts on devices). Managed devices get
  the accounts always, monitored ones only where a superadmin allows it (globally or per site).
- **Time axis next to the map, ports and traffic:** a filter of event kinds (devices and alerts, ports, clients, changes
  from the controller, manual changes) with an icon and a count for each, remembered in the browser; "only problems";
  marks carry the icon of the kind and the number of merged events; hovering a mark shows a preview, a click pins it.
  The time you move to is shared between the three sections. Manual changes are a new category of the site timeline.
  The scale of the axis changes with the mouse wheel or − / + (under an hour to over a week on a screen).
- **Less noise from neighbour discovery:** a neighbour that disappears and is back within 30 minutes without a link
  change no longer shows in the timeline and the port history.
- **Manual changes are records to decide:** whatever somebody sets on a device outside the controller shows as a
  record with who, from where, when and the commands, and with the backups from before and after the change (kept
  400 days). On a managed device that differs from its intent an administrator decides per port: accept it into the
  intent (it then survives a reconcile and a rebuild) or revert it; anything else can only be acknowledged.
  Activity → Manual changes is the searchable log across the customer, with a CSV export. Records cannot be deleted
  or rewritten from the interface. The takeover preview lists the manual changes a clean configuration will not
  contain, with their commands to copy.
- **Emergency access (MNG port):** a managed switch can have one port that stays an access port in the management
  network and that the port editor, bulk changes, port profiles and LACP never change (device detail → Settings →
  Emergency access). When a change cuts the switch off, plug a notebook into it and use WinBox → Neighbors.
- **MAC WinBox only from the management network** on managed switches and APs; MAC-Telnet stays off. Already managed
  devices get a change waiting for approval ("MAC WinBox jen ze sítě správy") after the next hourly inventory.
- **Print device settings:** a one-page sheet for the rack – identity, how to get in, ports, site networks. No
  passwords on it.
- **Stable map:** a device no longer moves in the map while its uplink never went down (link-drop counters).

- Removed code that nothing used after the change to two modes: the LACP / MLAG / "Prepare site
  VLANs" plan generators for monitored switches and the per-module management switch
  (`POST …/devices/{id}/modules`).

## 0.2.0 – 2026-12-20

### Changed – read before upgrading

- **Two modes: monitored and managed.** A monitored device is now only read. The controller no
  longer changes its configuration: port editing, bulk port changes, LACP, "Prepare site VLANs",
  DHCP reservations, the multi-link scenario and the site NTP / DHCP snooping plans are offered
  only for managed devices, and the per-module "Allow management" switches are gone. Where the
  controller has the commands ready (security findings, the multi-link scenario) a monitored
  device gets them to paste into WinBox. Monitoring, map, timeline, backups, change log, alerts,
  NetFlow/syslog, firmware updates, reboots and WinBox through the controller work as before.
- **A device becomes managed only from a clean configuration** (a prepared device, or a takeover:
  backup, reset, build from the intent). A switch that already had VLANs on its bridge is no longer
  taken under management without a reset; the adoption stops and asks.
- **Packages moved out of git** to GitHub releases. Install and upgrade with the two commands in
  the README; `git pull` + `packages/…deb` no longer works.

### Added

- Ports and LACP bonds "as they are": what a device carries today (a server trunk that announces
  nothing over LLDP, a bond made by hand) can be taken into its intent before a takeover; a
  hand-made bond blocks the takeover until then. New port mode "tagged only" (no untagged VLAN).
- Restore script from a device backup that runs on a factory-reset device, and "Re-provision
  management" for a device set up again by hand.
- Device backups keep a new version only when the configuration changed.
- IPsec tunnels (VPN → IPsec).
- A guard against deploying over manual changes: a managed device that already differs from the
  intent gets the plan only as a draft.

### Fixed

- The automatic revert of an unconfirmed change no longer overwrites what was fixed by hand in the
  meantime, restores the values from right before the change, and one failing step no longer stops
  the rest.
- Bonds are never renamed (a rename dropped the link).
- Phone layout: the bottom menu bar was vertical; between 761 and 820 px the menu stood above the
  content.

### Look

- "Look 3": one page header in every section, colour only where it carries a state, calmer
  overview, device panel and firewall matrix.

Not yet verified on real hardware: the restore script, the revert from the live state and the
takeover of ports/bonds "as they are" – try them on a test device first.
