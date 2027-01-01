# Proof file, format ruleparity/2

One JSON object:

- `format`: `"ruleparity/2"`
- `scope`: what the comparison covers, in words
- `zones`: number of zones, at least 1
- `conditions`: what rules depend on that the files cannot settle, such as a schedule,
  a user group or a domain name. Each has a `label` and the `sha256` of its full text
- `before`, `after`: `vendor`, `source`, `sha256` of the original file, `gaps`, and `rules`
- `tree`: the proof, as one string

A rule has `name`, `permit`, `src`, `dst`, `src_zone`, `dst_zone` (sorted lists of
`[low, high]`) and `service` (boxes of `[proto low, proto high, source port low,
high, destination port low, high]`). For ICMP the port fields hold type and code.
A rule with `if` also needs every condition listed there, by index, to hold.
When FortiGate virtual IPs are in use, the zone numbers also carry the traffic
class: destination zone = zone + (number of zones) x class. Class 0 is ordinary
traffic, and class k is traffic translated by the k-th virtual IP.
The first matching rule decides, and the last rule matches every packet.

The tree describes cuts of the space of all packets, in preorder, separated by
spaces:

- `D:V` cuts the current box in dimension D at value V. Values below V belong to
  the next subtree, the others to the one after it. Dimensions: 0 source address,
  1 destination address, 2 protocol, 3 source port, 4 destination port,
  5 source zone, 6 destination zone.
- `7:C` splits on condition C. The next subtree is the case where it does not hold,
  the one after it where it does.
- `=` claims that both rule lists treat every packet in the box the same.
- `!` claims that they treat every packet in the box differently.

Because every cut keeps both halves, the leaves cover each packet exactly once.
The checker verifies each leaf from the rules alone.

A condition has the same value for both rule lists, because both files write it
the same. Nothing is assumed about how different conditions relate. The checker
cannot confirm that, for example, a domain name has the same address on both
firewalls. Format 1 is the same without conditions, and the checker reads both.

A valid proof is about the rule lists in the file. It does not show that they were
read correctly from the original configuration, and it does not cover the `gaps`.
