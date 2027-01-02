# Radio Planning for Concord Fleets

Concord assumes the network fails routinely and converges anyway. This document is about making it fail rarely: how far stock radios reach, which antenna belongs where, and how to lay out cells so density, not raw node count, stays inside the protocol’s comfort zone.

Link numbers are 2.4 GHz; shift by about -7 dB for 5 GHz planning, and read band selection below before spending anything.


Companion documents: docs/scaling.md (protocol ceilings),
docs/deployment.md (Plan density), docs/architecture.md (anchors:
stable, reachable rendezvous fleet members with stable address and
position).


## Band selection


This comes first, because it shapes everything below. No single
band wins outdoors; range and capacity pull opposite ways:

| Band | Reach | Channels | Best use |
| --- | --- | --- | --- |
| 2.4 GHz | Longest reach, best obstacle punch-through | Only 3 non-overlapping channels, crowded spectrum | Default for single-cell coverage: one pit, one yard, one warehouse floor; sync/gossip: yes |
| 5 GHz | ~6-8 dB shorter through obstacles; fine outdoors over hundreds of meters with line of sight | Many more channels, far less congestion | Default for multi-cell sites: channels are what cell splitting spends, and 5 GHz has them; sync/gossip: yes |
| 6 GHz | Shortest reach; useless at pit scale | Huge clean spectrum | Depot-yard dense cells and short high-rate links; sync/gossip: yes, on short links only |
| sub-GHz | Kilometers at milliwatts | Kilobits per second | Position pings and telemetry only; cannot carry journal sync or images; sync/gossip: no |
| licensed (CBRS, private LTE/5G) | Mine scale: planned cells, real mobility | Megabits | The real answer at mine scale; needs a license or a carrier, which is an ops decision, not a radio tweak. CBRS is Citizens Broadband Radio Service (the 3.5 GHz shared-licensed band); LTE is Long Term Evolution (4G cellular); sync/gossip: yes |


## The one equation


Symbols and units, once:

* **TX:** transmit power, in dBm.
* **RX:** received power, in dBm.
* **TX_gain / RX_gain:** transmit/receive antenna gains, in dBi.
* **dBm:** decibel-milliwatts, power relative to 1 mW, log scale.
* **dBi:** decibel-isotropic, antenna gain relative to a theoretical isotropic radiator.

Free-space path loss in dB, distance in km, frequency in MHz:

```text
loss = 20*log10(d) + 20*log10(f) + 32.44
```

At 2400 MHz the last two terms total ~100, so the rule is brutal and
simple: every doubling of distance costs 6 dB (4x power), forever (so +3 dB - double the watts - buys 1.4x distance). Received
power is then:

```text
RX = TX + TX_gain + RX_gain - loss - margin
```

Worked at stock power (20 dBm radio, 3 dBi whips both ends, 12 dB pit
margin), against the one planning pair used everywhere in this
document: **-75 dBm is the full-rate target** (plan full-rate links at
-75 dBm or better); **-80 dBm is the low-rate floor (plan-here for
low-rate traffic only**, such as Concord's KB-scale sync and gossip);
**below -80 dBm, move the antenna**.

At 500m the loss derivation is: loss = 20*log10(0.5) + 20*log10(2400) + 32.44, about -6 + 67.6 + 32.44 = ~94 dB. At exactly -80, a link is low-rate usable,
not full-rate:

```text
100 m:  20 + 3 + 3 - 80  - 12 = -66 dBm   full-rate target met
300 m:  20 + 3 + 3 - 90  - 12 = -76 dBm   low-rate usable only (below -75 full-rate target)
500 m:  20 + 3 + 3 - 94  - 12 = -80 dBm   at -80 low-rate floor: plan-here only for low-rate traffic
1 km:   20 + 3 + 3 - 100 - 12 = -86 dBm   below -80 low-rate floor: move the antenna
```

Takeaway: stock radios cover a few hundred meters of pit with margin.


## Power is the weakest lever

Range grows with the square root of power spending, at the poor rate already priced under "The one equation" above. Regulators cap effective radiated power before blasting gets useful.
That cap is effective isotropic radiated power (EIRP); Federal
Communications Commission (FCC) point-to-multipoint EIRP is about
4 W total, radio plus antenna gain combined.


So the design order is always: placement first, gain second, rate
third, power last. The client side stays near 100 mW in every design
below; range comes from the fixed side.


## Antenna catalog: which, where, what gain


| Antenna | Gain | Pattern | Use |
| --- | --- | --- | --- |
| omni (stock whip) | 2-3 dBi | doughnut pattern, hears all directions weakly | Every vehicle, every robot, no exceptions |
| sector (panel) | 12-16 dBi, 60-120 deg beam | wedge pattern, one strong slice of the compass | Rim mast covering a pit, depot yard, one wall of a warehouse; three 120-deg sectors = full circle at ~14 dBi each |
| directional panel | 18-24 dBi, narrow beam | flashlight pattern, one strong line | Fixed point-to-point (mast to depot office), never for roamers |
| dish/grid | 24-30 dBi | laser pattern, backhaul only (backhaul: site-to-HQ or inter-cell link) | Site to headquarters (HQ), mast to fiber head; useless for fleet access: a truck drives out of the beam in seconds |


Gain is direction, not magic: a 14 dBi sector hears 25x better inside
its wedge (10^(14/10) ≈ 25) and nearly nothing behind it. That selectivity is the point:
it rejects interference from outside the cell while reaching far
inside it.


Vehicle rule: roamers always carry omnis. A directional antenna on a
moving truck points at the sky, the ground, and other trucks in
rotation. Gain belongs on masts, which hold still.


## Capacity per cell: contenders, not area


A radio cell is a contention domain (radios mutually in range of one access point (AP), contending for airtime). A segment (docs/scaling.md) is a membership domain (nodes mutually reachable for probing, gossip, and journal sync).

Splitting cells does not split a segment when anchors are backhauled and membership still reaches across cells; a segment splits only when membership reachability breaks (a partition), and backhauling cells together does not raise the segment ceiling. Keep the two ceilings separate: cells are sized by simultaneous contenders, segments by total reachable node count.


The binding constraint per cell is airtime contention, not signal.
Carrier-sense multiple access (CSMA) degrades as contention grows:
degradation begins around the ~25 planning number of simultaneous
active contenders, regardless of bars (the signal-strength bars a
client displays). Radios spend their time deferring instead of
sending.


Concord’s appetite per node is small, about 50-100 kbps average, and a
calm fleet goes nearly quiet because gossip publishes only on change.
But simultaneous contender count is what it is, so plan cells by
headcount at peak activity, not registered fleet size.


| Simultaneous contenders mutually in range | Verdict |
| --- | --- |
| <= 25 | One cell, stock AP, no thought needed |
| 26-50 | Split into 2 cells (~25 each) by default; one cell only under the calm-traffic exception below |
| > 50 | Split into sectors or channels, ~25 per cell (3 cells at 51-75, and so on) |


Calm-traffic exception: a 26-50 contender area may stay one cell only
if peak simultaneous activity is verified calm at the worst moment
(parked trucks with sleeping radios, publish-on-change quiet, measured
airtime at shift change, not daytime registration count). Default to
splitting: the exception lapses the moment all contenders roam at once.

**Worked example: 40-truck pit.** Decision: 40 > the ~25-per-cell cap, so split into two 60° sectors.

* **Layout:** All 40 trucks in this 1 km^2 pit lie inside the two sectors' combined 120-degree wedge (footprint at ~600 m radius is about 0.38 km^2, roughly a third of the site, not spread over the whole square kilometre).
* **Sector choice:** Two 60-deg sectors on different channels, ~20 trucks each, each with full airtime, one anchor with backhaul behind both; cost: one extra panel antenna.
* **Arithmetic (chosen design, per sector):** Each sector serves its ~20 trucks from the rim mast, farthest about 600 m away: 20 dBm TX + 16 dBi sector + 3 dBi truck whip - ~96 dB path loss at 600 m - 12 dB margin is about -69 dBm per sector, so every truck is at -70 dBm or better and the stated gain supports the claim.

The rejected alternative, one big omni cell at higher power, would be louder, slower, and illegal sooner.

**Worked example: 200-node site.** Eight cells of ~25 nodes on staggered channels (1, 6, 11, then 5 GHz where clients support it), anchors as the backhaul point per cell or per pair of cells. This is the same “let distance segment for free” doctrine as the protocol layer: partitions converge, so cells may overlap loosely without harm.

Per Capacity above, those 8 backhauled cells are still one segment, so the ~200-node single-segment ceiling in docs/scaling.md applies cluster-wide.


**Counter-intuitive lever:** Turn transmit power DOWN to shrink an
overfull cell. A quieter AP holds fewer trucks, shedding the fringe
to the neighboring cell.


## Partitioning for correct density: the procedure


1. **MAP:** Walk the site. Mark where machines dwell (loading bays,
   crusher, depot) vs transit (haul roads). Dwell points are cells;
   roads are overlap.
2. **COUNT:** Worst-case simultaneous contenders per area, not
   registered fleet size. Parked trucks with sleeping radios barely
   count; forty trucks mid-shift-change all gossip at once.
3. **PLACE:** One cell per ~25 contenders. A mast at 15 m sees over
   dust and bodies. Aim sectors down into the work area, not across it.
4. **SPLIT:** Different channels for adjacent cells (1/6/11 at 2.4 GHz;
   move multi-cell sites to 5 GHz where clients support it, channels
   are plentiful there). Same channel adjacent means one big contention
   domain no matter how many APs you bought.
5. **ANCHOR:** One rendezvous anchor per backhaul point, stable
   address, stable position. Anchors live where fiber and power live:
   depot office, rim mast, site server container.
6. **MARGIN:**
   * **Verification:** Every full-rate work area meets the -75 target above, with 10-15 dB fade margin for dust,
     multipath off pit walls, and truck bodies, wherever full-rate
     service is planned.
   * **Boundary:** Keep anything that does not meet that target only where low-rate service is explicit (see "The one equation" above); below the low-rate floor, move the antenna.


**Warehouse variant:** Racks are metal canyons. Treat each aisle zone
as its own cell with the AP at the aisle end firing down its length;
aisles act as waveguides and isolate nicely. One AP per 2-4 aisles is
typical; 5 GHz helps here because its shorter reach becomes free
isolation between zones.


**Field variant (surveyor far out):** No cell reaches it, and that is
fine. Options in order: an LTE cell within ~5 km, a satellite-fed
relay it visits, or plain delay tolerance. Partition, work, sync on
return. The protocol already handles all three; the radio plan only
has to stop pretending WLAN does 50 km.


## How the protocol meets the radio


* **Change-triggered gossip:** Gossip sends only on change, so a calm
  fleet is a quiet fleet. Busy airtime correlates with busy machines,
  exactly when fresh data matters.
* **5s pull bursts:** The 5s pull bursts are the heaviest periodic
  traffic: N-1 sync requests per node per tick over pooled sessions
  (sessions are reused per peer for up to 60s, so handshakes
  amortize; the per-tick cost is the requests/applies, not new
  handshakes). Size cells so a tick’s burst fits the airtime with
  margin; the per-tick sync cost is in docs/scaling.md.
* **Discovery multicast:** Discovery multicast rides the 5s cadence; budget its airtime.
* **Journal deltas and staged bulk data:** Journal deltas are small
  when calm (a few events per tick fleet-wide) and images/models
  move over the wired backhaul between anchors, never over the field
  WLAN if operations stages them at the depot first.


## Checklist before calling a site done


* Every full-rate work area meets the -75 target above with fade margin; any area that does not is explicitly low-rate only, and below the low-rate floor there is no planned service.
* One truck driving the full site plan stays associated (roams, not
  drops) or partitions cleanly and resyncs on return, both verified,
  not assumed.
* Cells split airtime, not the segment (see Capacity above).


## Where it lives


| Component | Where |
| --- | --- |
| Discovery multicast (mDNS) | mDNS (multicast DNS, local service discovery without a DNS server) browses every 5s on every node for first-contact discovery; that steady-state multicast is part of the airtime budget, and the 5s pull bursts stay the heaviest periodic traffic |
| Dataplane discovery (DDS/MQTT) | DDS (Data Distribution Service) or MQTT (Message Queuing Telemetry Transport, brokered publish/subscribe messaging) discovery on /concord/discovery where those planes are up: announcements ride the same 5s cadence, so enabling DDS or MQTT discovery adds one small multicast or brokered publish per node per tick |
