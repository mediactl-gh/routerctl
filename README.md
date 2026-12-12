# RouterCTL

*CLI first Router and Home Network Security*

## Getting started
Start **routerctl** from the command line.

```text
.\routerctl.cmd
█████▄  ▄████▄  ██  ██  ██████  ██████  █████▄  ▄█████  ██████  ██
██  ██  ██  ██  ██  ██    ██    ██      ██  ██  ██        ██    ██
█████▀  ██  ██  ██  ██    ██    █████   █████▀  ██        ██    ██
██ ▀█▄  ██  ██  ██  ██    ██    ██      ██ ▀█▄  ██        ██    ██
██  ██  ▀████▀  ▀████▀    ██    ██████  ██  ██  ▀█████    ██    ██████

              CLI first Router and Home Network Security

Type help for commands, start to run the router, or admin for the live console.

routerctl> 
```

Then,
- Setup the `router` ssid and password
- `start` the hotspot
- Let clients log in and use the network
- See live traffic and apply router actions as needed

### Admin view
Start **admin** op from the CLI.

![RouterCTL admin view.](docs/admin.png)

It shows hierarchical view of the **Router**, the connected **Devices**, and the traffic relevant to the time window for the **Service**.

Press Enter on Router element to see its actions popup menu.

<img src="docs/router-actions.PNG" width="500" alt="Router actions">

Press Enter on the connected **Device** to see its actions popup menu, set up the device and set rules and restrictions.

Device actions

<img src="docs/device-actions.PNG" width="500" alt="Device actions">

## Commands
routerctl is CLI first app, meaning all operations can be done from the interactive CLI.

```text
routerctl> help
CLI first Router and Home Network Security

 CORE
   wan           show | up | down
   lan           show | neighbors | stats | ping
   wifi          show | rename | password
   dhcp          show | leases | reserve | unreserve | option
   dns           show | query | flush | record | upstream | forward
   route         show | get | add | remove
   nat           show | forward
   firewall      show | reload | held | hold | release | rule | rules
   conntrack     show | kill
   qos           show | limit | priority | latency | loss | reset

 APPLICATION
   router        list | add
   device        show | rename
   policy        show | reload | block | unblock | schedule | lists | hold | respond | forward
   traffic       device | destination | connection | conversation | tree | sites | ended | policy | all | search
   diagnostics   ping | trace | tcp | dns | ptr | whois | route | neighbors | interfaces | lease | policy | last
   inspection    live | open | proxy | retention | status | enable | disable | reload
   recording     show | set | sample | note | archive
   logs          system | activity

 start           Start the selected router
 stop            Stop the selected router
 status          Show network and traffic overview
 live            Open the live Inspect view
 admin           Open the live network console
```

## Inspect view
Run `live` to open the Inspect view for all clients. From Admin, choose **Inspect live** to focus on a device, service, target, or flow.

![RouterCTL Inspect view showing live network traffic](docs/inspect.PNG)

### Actions
For the admin view or the inspect view, Press Enter on Service/Target/Flow to see the actions popup menu, set restrictions or inspect content and details.

Service/Target/Flow actions

<img src="docs/service-actions.PNG" width="500" alt="Service, target and flow actions">

Choose **Diagnostics** from the actions menu to check DNS resolution, ping, trace, or other network diagnostic actions.

<img src="docs/diagnostics-actions.PNG" width="500" alt="Diagnostics actions for a network target">

### Design principles

- **CLI first.** Expose all operations through the CLI.
- **Config first.** Saved modules' settings in `.config`.
- **State separation.** Persistent runtime state in `.out`, per modules when practical.
- **Domain-oriented.** Prefer naming and organize modules around real world network components.
- **Strict orthogonality.** Keep modules, code and logic independent and decoupled, generally speaking.
- **Simplicity.** Keep code concise. Organizes related code in sections for readability. Avoid code duplication, as well redundant wrappers or uneeded abstraction.

### Source layout

| Source | Responsibility |
| --- | --- |
| `core/` | Netowrk 1st class building blocks and contracts.
| `providers/` | Implemented specific network components and protocols. |
| `app/` | Application-level operations and network orchestration. |
| `traffic/` | Capture and inspect packets, track flows, record and replay samples, and report usage. |
| `ctl`, `tui/` | Commands interfaces CLI routerctl.py and admin TUI. |
| `linux/` | Assemble the kernel and initramfs from Alpine packages and the files in `linux/rootfs/`. |
