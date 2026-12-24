#include "vmlinux.h"

#include <bpf/bpf_endian.h>
#include <bpf/bpf_helpers.h>

#define ETH_ALEN 6
#define ETH_P_IP 0x0800 // ipv4
#define MAX_BACKENDS 64
#define MAX_CONN 65535

struct backend_config {
  __be32 ip;
  __u32 id;
  __u8 mac[ETH_ALEN];
};

struct service_config {
  __be32 vip;
  __be16 port;
  __u8 protocol;
  __u8 lb_mac[ETH_ALEN];
};

struct flow_key {
  __u32 src_ip;
  __u32 dest_ip;
  __u16 src_port;
  __u16 dest_port;
  __u8 protocol;
};

// Backend IP and MAC address map
struct {
  __uint(type, BPF_MAP_TYPE_ARRAY); // defines *type[BPF_MAP_TYPE_ARRAY]
  __uint(max_entries, MAX_BACKENDS);
  __type(key, __u32);
  __type(value, struct backend_config);
} backends SEC(".maps");

struct {
  __uint(type, BPF_MAP_TYPE_ARRAY);
  __uint(max_entries, 1);
  __type(key, __u32);
  __type(value, struct service_config);
} services SEC(".maps");

// backend count
struct {
  __uint(type, BPF_MAP_TYPE_ARRAY);
  __uint(max_entries, 1);
  __type(key, __u32);
  __type(value, __u32);
} backend_count SEC(".maps");

// round robin counter
struct {
  __uint(type, BPF_MAP_TYPE_ARRAY);
  __uint(max_entries, 1);
  __type(key, __u32);
  __type(value, __u32);
} rr_counter SEC(".maps");

// track connections

struct {
  __uint(type, BPF_MAP_TYPE_LRU_HASH);
  __uint(max_entries, MAX_CONN);
  __type(key, struct flow_key);
  __type(value, __u32);
} connections SEC(".maps");

// The __always_inline macros is used to tell the compiler to inline a function
// ( refer ebpf docs for more info)
static __always_inline __u32 select_backend(void) {
  // round robin selection
  __u32 zero = 0; // to start accessing first elements in each maps

  __u32 *count = bpf_map_lookup_elem(&backend_count, &zero);

  __u32 *counter = bpf_map_lookup_elem(&rr_counter, &zero);

  if (!count || !counter)
    return MAX_BACKENDS; // TODO: return specific errors later

  if (*count == 0 || *count > MAX_BACKENDS)
    return MAX_BACKENDS;

  __u32 current = __sync_fetch_and_add(counter, 1);
  return current % *count;
}

SEC("xdp")
int xdp_load_balancer(struct xdp_md *ctx) {
  void *data = (void *)(long)ctx->data;
  void *data_end = (void *)(long)ctx->data_end;

  __u32 zero = 0;
  // Retrieve service conf
  struct service_config *service = bpf_map_lookup_elem(&services, &zero);
  if (!service)
    return XDP_PASS;

  bpf_printk("xdp_load_balancer received packet");

  // Parse ethernet header
  struct ethhdr *eth = data;
  if ((void *)(eth + 1) > data_end)
    return XDP_PASS;

  // Check if the packet is IP (IPv4)
  if (eth->h_proto != bpf_htons(ETH_P_IP))
    return XDP_PASS;

  // Parse IPv4 header
  struct iphdr *iph = (struct iphdr *)(eth + 1);
  if ((void *)(iph + 1) > data_end)
    return XDP_PASS;

  // validate header len 
  if(iph->version != 4 || iph->ihl < 5) 
      return XDP_PASS;
  if((void *)iph + iph->ihl * 4 > data_end) 
      return XDP_PASS;
  

  // Only handle TCP for now
  if (iph->protocol != IPPROTO_TCP)
    return XDP_PASS;

  bpf_printk("Received Source IP: 0x%x", bpf_ntohl(iph->saddr));
  bpf_printk("Received Destination IP: 0x%x", bpf_ntohl(iph->daddr));
  bpf_printk("Received Source MAC: %x:%x:%x:%x:%x:%x", eth->h_source[0],
             eth->h_source[1], eth->h_source[2], eth->h_source[3],
             eth->h_source[4], eth->h_source[5]);
  bpf_printk("Received Destination MAC: %x:%x:%x:%x:%x:%x", eth->h_dest[0],
             eth->h_dest[1], eth->h_dest[2], eth->h_dest[3], eth->h_dest[4],
             eth->h_dest[5]);

  if (iph->daddr != service->vip)
    return XDP_PASS;

  // Parse TCP header
  struct tcphdr *tcp = (void *)iph + iph->ihl * 4; // ignore IP header

  if ((void *)(tcp + 1) > data_end)
    return XDP_PASS;
  // check TCP data offset(TCP header)
  if(tcp->doff < 5) 
      return XDP_PASS;
  if((void *)tcp + tcp->doff * 4 > data_end)
      return XDP_PASS;

  // Match service port
  if (tcp->dest != service->port)
    return XDP_PASS;

  struct flow_key flow = {};
  flow.src_ip = iph->saddr;
  flow.dest_ip = iph->daddr;
  flow.src_port = tcp->source;
  flow.dest_port = tcp->dest;
  flow.protocol = iph->protocol;

  // Check if this conn already exists
  __u32 *exists = bpf_map_lookup_elem(&connections, &flow);
  __u32 backend_index;
  if (exists) {
    backend_index = *exists;
  } else {
    // select using round robin
    backend_index = select_backend();
    if (backend_index >= MAX_BACKENDS)
      return XDP_PASS;

    // store conn mapping
    long ret =
        bpf_map_update_elem(&connections, &flow, &backend_index, BPF_NOEXIST);
    // another CPU might have inserted this simultaneously
    if (ret != 0) {
      exists = bpf_map_lookup_elem(&connections, &flow);

      if (!exists)
        return XDP_PASS;

      backend_index = *exists;
    }
  }

  // Retrieve selected backend
  struct backend_config *backend =
      bpf_map_lookup_elem(&backends, &backend_index);

  if (!backend)
    return XDP_PASS;

  //
  // implement DSR(direct server return) or DRM(direct routing mode) forwarding (
  // preserve the dest IP (VIP)
  // change the dest MAC to backend MAC)

  __builtin_memcpy(eth->h_dest, backend->mac, ETH_ALEN);
  __builtin_memcpy(eth->h_source, service->lb_mac, ETH_ALEN);

  bpf_printk("Redirecting packet to new IP 0x%x from IP 0x%x",
             bpf_ntohl(iph->daddr), bpf_ntohl(iph->saddr));
  bpf_printk("New Dest MAC: %x:%x:%x:%x:%x:%x", eth->h_dest[0], eth->h_dest[1],
             eth->h_dest[2], eth->h_dest[3], eth->h_dest[4], eth->h_dest[5]);
  bpf_printk("New Source MAC: %x:%x:%x:%x:%x:%x\n", eth->h_source[0],
             eth->h_source[1], eth->h_source[2], eth->h_source[3],
             eth->h_source[4], eth->h_source[5]);
  // Return XDP_TX to transmit the modified packet back to the network
  return XDP_TX;
}

char LICENSE[] SEC("license") = "Dual BSD/GPL";
