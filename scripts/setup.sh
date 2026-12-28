#!/usr/bin/env bash
set -euo pipefail

# Clean up any previous test environment
for ns in client lb backend1 backend2; do
    sudo ip netns del "$ns" 2>/dev/null || true
done

sudo ip link del br-lugo 2>/dev/null || true

# Create namespaces
for ns in client lb backend1 backend2; do
    sudo ip netns add "$ns"
done

# Create bridge
sudo ip link add br-lugo type bridge
sudo ip link set br-lugo up

# Create veth pairs
sudo ip link add veth-client type veth peer name eth0 netns client
sudo ip link add veth-lb type veth peer name eth0 netns lb
sudo ip link add veth-backend1 type veth peer name eth0 netns backend1
sudo ip link add veth-backend2 type veth peer name eth0 netns backend2

# Connect host-side interfaces to bridge
for iface in veth-client veth-lb veth-backend1 veth-backend2; do
    sudo ip link set "$iface" master br-lugo
    sudo ip link set "$iface" up
done

# Configure MAC addresses
sudo ip -n client link set eth0 address 02:00:00:00:00:10
sudo ip -n lb link set eth0 address 02:00:00:00:00:01
sudo ip -n backend1 link set eth0 address 02:00:00:00:00:02
sudo ip -n backend2 link set eth0 address 02:00:00:00:00:03

# Bring interfaces up
for ns in client lb backend1 backend2; do
    sudo ip -n "$ns" link set lo up
    sudo ip -n "$ns" link set eth0 up
done

# Assign IP addresses
sudo ip -n client addr add 10.0.0.10/24 dev eth0
sudo ip -n lb addr add 10.0.0.1/24 dev eth0
sudo ip -n lb addr add 10.0.0.100/32 dev eth0

sudo ip -n backend1 addr add 10.0.0.2/24 dev eth0
sudo ip -n backend2 addr add 10.0.0.3/24 dev eth0

# Configure VIP on backend loopbacks
sudo ip -n backend1 addr add 10.0.0.100/32 dev lo
sudo ip -n backend2 addr add 10.0.0.100/32 dev lo

# Suppress backend ARP replies for VIP
for ns in backend1 backend2; do
    sudo ip netns exec "$ns" sysctl -qw net.ipv4.conf.all.arp_ignore=1
    sudo ip netns exec "$ns" sysctl -qw net.ipv4.conf.eth0.arp_ignore=1
    sudo ip netns exec "$ns" sysctl -qw net.ipv4.conf.all.arp_announce=2
done

# Just to test
echo "Lugo test topology created."
echo "Client:   10.0.0.10"
echo "LB:       10.0.0.1"
echo "VIP:      10.0.0.100"
echo "Backend1: 10.0.0.2"
echo "Backend2: 10.0.0.3"

