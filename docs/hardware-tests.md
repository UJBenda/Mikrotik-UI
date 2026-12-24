# Hardware tests

> Czech version: [cs/hardware-tests.md](cs/hardware-tests.md).

The automated tests check the scripts the controller generates, not what RouterOS does with them. This page says
which parts were tried on a real device, on which model and RouterOS version, and how to try the rest.
Installation and adoption are covered by [test-plan.md](test-plan.md).

**No new modules until S1–S9 pass.**

## Results

`OK` = passed · `FAIL` = did not pass · `–` = not tried. A result counts only for the model and version it names;
add a row for another combination.

| Test | What | Result | Model | RouterOS | Date |
| --- | --- | --- | --- | --- | --- |
| S1 | Clean takeover of a switch | – | – | – | – |
| S2 | MNG port and MAC WinBox | – | – | – | – |
| S3 | Automatic revert after a cut-off | – | – | – | – |
| S4 | Revert keeps a manual fix | – | – | – | – |
| S5 | Safeguard for the devices behind | – | – | – | – |
| S6 | Manual changes | – | – | – | – |
| S7 | Personal RouterOS accounts | – | – | – | – |
| S8 | Restore from a backup after a reset | – | – | – | – |
| S9 | Command check against the console | – | – | – | – |
| G1 | Gateway takeover and zone rules | – | – | – | – |
| G2 | Multiple internet links | – | – | – | – |
| G3 | WireGuard for clients | – | – | – | – |
| G4 | WireGuard between sites | – | – | – | – |
| G5 | IPsec to a third-party peer | – | – | – | – |
| G6 | IPv6 from the provider | – | – | – | – |
| G7 | Static DNS records | – | – | – | – |

Already reported working on a real network (November 2026, models and versions not recorded): the read-only firewall
zone matrix, 60 GHz link charts, internet latency and availability, alerts for unmanaged switches, Ethernet port
errors.

## What you need

- Two test switches with RouterOS v7 whose configuration you may lose: **A** connected to the router, **B** connected
  behind A. S1–S9 need nothing else. A 16 MB model makes a good second pair later.
- A separate test site in the controller with networks: management 99, office 10, guests 20.
- A laptop with WinBox and physical access to both switches.
- For G1–G7 a test router. **Never try S1–S6, S8 or G1–G7 on a device that carries real traffic.**

Before every test download an export of the device to the laptop (`/export file=before`). When something fails, stop,
do not repair the device yet, and keep the output of:

```
/system resource print
/log print where message~"mtc|obnova"
/export
```

Remove passwords, keys and the check-in token from the export before sending it to anybody.

## Round 1 – switches

Go in this order; later tests rely on the earlier ones.

### S1 – Clean takeover of a switch

1. Adopt A and B as monitored devices of the test site and wait for the first inventory.
2. A → Settings → take it under management. In the preview check the uplink port and that there is no blocker.
   Create the takeover plan and approve it in Activity → Changes.
3. **Pass:** the switch resets and reports again within 15 minutes, the plan is applied and the log contains
   `mtc: bootstrap hotov`. A laptop on an office port gets an office address.
4. Do the same with B, and open its settings again after an hour: no difference against the intent is offered.

### S2 – MNG port and MAC WinBox

1. A → Settings → Emergency access: choose a free port and deploy. Print the settings sheet.
2. Plug the laptop into that port. **Pass 1:** WinBox → Neighbors shows A and a login by MAC address works.
3. Plug the laptop into an office port. **Pass 2:** a login by MAC address does not work.
4. Try to change the MNG port in the port editor and in a bulk change. **Pass 3:** both leave it alone.

### S3 – Automatic revert after a cut-off

Works when the controller is outside the management network of the switch (A reaches it through the gateway). When both
are in the same network, skip step 1, deploy a change of an unused port and unplug the uplink the moment the deployment
starts; plug it back only after 6 minutes.

1. In the site networks set a **wrong gateway** for the management network (an unused address in it), then give A its
   present address as a static one, and save. Keep B on DHCP.
2. **Pass 1:** nothing is deployed by itself; a dialog shows the step in red and "Deploy" is locked until you tick
   the confirmation.
3. Confirm and deploy. A stops reporting.
4. **Pass 2:** within about 5 minutes A returns to the old address by itself, reports again and the plan is marked as
   reverted. `/system scheduler print` and `/system script print` contain no `mtc-revert` any more.
5. Put the right gateway back in the site networks before the next test.

### S4 – The revert keeps a manual fix

1. Prepare the wrong gateway as in S3, but do not deploy it yet. Then change the network of an unused port of A
   (office → guests) and save; the waiting change now contains both. Confirm and deploy.
2. While A is cut off, connect from the **MNG port** over MAC in WinBox and set the PVID of that port to 99 by hand.
3. **Pass:** after the revert the management address is the original one and the port keeps **your** value. The log
   says `zmenen rucne po zmene - ponechavam`. Then put the
   right gateway and the port back.

### S5 – The safeguard watches the devices behind

1. On A set an exception for the port that leads to B: access, office. B loses the management network, A does not.
2. The change is red ("a switch behind the port"). Confirm it and deploy.
3. **Pass:** A keeps reporting, but the deployment bar says it is waiting for the devices behind. The change is not
   confirmed, A reverts it after about 5 minutes and B reports again. The change log names B. Remove the exception afterwards.
4. Control test: change an unused port on A. **Pass:** it is confirmed within about two minutes.

### S6 – Manual changes

This also verifies an assumption: under which name RouterOS records what the check-in script does.

1. In WinBox change the network of a port on A (office → guests), and separately set `/snmp set enabled=yes`.
2. Wait for the inventory (5 minutes with the default interval). **Pass 1:** the device panel → Statistics and
   history shows a record with the right user, time and commands, and later both backups.
3. Decide: accept the port into the intent. **Pass 2:** nothing changes on A and no difference is offered any more.
4. Change another port and choose to revert it. **Pass 3:** a change is prepared; after approval the port is back.
5. Deploy any change from the controller. **Pass 4:** it does **not** appear among the changes to decide.
   Send the output of `/system history print detail`, whatever the result is.

### S7 – Personal RouterOS accounts

1. Users: give yourself an account on the devices. In My accounts on devices show the password.
2. **Pass 1:** `/user print where comment="mtc user"` on A shows the account with the group of your role, and it can
   log in from WinBox.
3. Change something with that account. **Pass 2:** the record from S6 carries its name, not `admin`.
4. Have a new password generated. **Pass 3:** after the next report the old one no longer works.
5. Remove the account. **Pass 4:** it disappears from A; the original `admin` stays.

### S8 – Restore from a backup after a reset

1. On B create the restore script from its latest backup, with a new admin password, and follow the steps in the
   dialog (upload, reset with `run-after-reset`).
2. **Pass 1:** the log ends with `obnova: hotovo, chyb: 0`. With another number send all lines `obnova: nejde …`.
3. Log in as `admin` with the new password, then in the controller ⋯ → set up management again.
4. **Pass 2:** B is online again in the same site and still managed, and the difference between the last two backups
   shows nothing but certificates and the service account. Send
   anything else it shows.

### S9 – Command check against the console

1. Open the preview of any waiting change and use the button that checks the commands.
2. **Pass:** the result is "checked", not "unchecked". "Unchecked" means the device did not return its dictionary –
   send the RouterOS version.

## Round 2 – gateway

Only after round 1 and only on a test router. Each one starts with the wizard of its module.

- **G1 – takeover and zones:** clients in every network get an address and reach the internet; guests do not reach
  the office; from the internet side no port answers. Changing a rule between zones takes effect immediately.
- **G2 – multiple links:** unplug the main link. Traffic moves to the backup and returns after it is plugged back;
  write down both times.
- **G3 – WireGuard for clients:** a phone on mobile data connects by the one-time invitation and reaches only what its
  zone allows. After removing the client the connection ends.
- **G4 – between sites:** both networks reach each other; after a restart of either router the tunnel comes up itself.
- **G5 – IPsec:** the tunnel to a third-party device comes up, traffic flows both ways and survives a renewal (leave it
  overnight).
- **G6 – IPv6:** a client gets an address from the delegated prefix and `ping -6` works; from the internet the client
  is not reachable.
- **G7 – DNS records:** a record created in the controller is answered in the network, and records made by hand stay.
