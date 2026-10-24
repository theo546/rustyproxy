# Next

What could raise the ceiling, measured in October 2026 between Hetzner VMs at 66
datagrams of 300 bytes per second and per player. That ceiling is set by three
things. On the agent, each datagram costs one send and one receive on its player's
own socket, which upstreams need to tell players apart. phantun pays per packet in
userspace, over a single fake TCP connection. And the VMs' network drops packets
past about 100 000 per second.

| Change | Gain | When it matters | Cost |
|---|---|---|---|
| Spread players over several agent threads, independently of the edge's lanes | Agent ceiling ×N, without diluting packing | Beyond about 1500 players | High: queues between threads, new failure cases |
| io_uring for the per-player sends and receives | Much less CPU on the agent | Very high load | Very high, and Docker blocks io_uring by default, one of the deployment targets |
| Bypass the kernel network stack (AF_XDP) | Large gain per packet | Tens of thousands of players | Huge, and depends on the NIC driver |
| Replace phantun with a transport of our own | Removes the largest cost of a 1-vCPU edge | 1-vCPU edge, high load | A project of its own |
