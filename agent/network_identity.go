package main

import (
	"net"
	"sort"
)

type networkIdentity struct {
	IPAddresses  []string `json:"ip_addresses"`
	MACAddresses []string `json:"mac_addresses"`
}

func collectNetworkIdentity() *networkIdentity {
	interfaces, err := net.Interfaces()
	if err != nil {
		return nil
	}
	ips, macs := map[string]bool{}, map[string]bool{}
	for _, item := range interfaces {
		if item.Flags&net.FlagUp == 0 || item.Flags&net.FlagLoopback != 0 {
			continue
		}
		addresses, err := item.Addrs()
		if err != nil {
			return nil
		} // Preserve the previous report on collection failure.
		for _, address := range addresses {
			ip, _, err := net.ParseCIDR(address.String())
			if err == nil && ip.IsGlobalUnicast() && !ip.IsLoopback() {
				ips[ip.String()] = true
			}
		}
		if len(item.HardwareAddr) == 6 && item.HardwareAddr[0]&1 == 0 && item.HardwareAddr.String() != "00:00:00:00:00:00" {
			macs[item.HardwareAddr.String()] = true
		}
	}
	result := &networkIdentity{IPAddresses: []string{}, MACAddresses: []string{}}
	for value := range ips {
		result.IPAddresses = append(result.IPAddresses, value)
	}
	for value := range macs {
		result.MACAddresses = append(result.MACAddresses, value)
	}
	sort.Strings(result.IPAddresses)
	sort.Strings(result.MACAddresses)
	if len(result.IPAddresses) > 64 {
		result.IPAddresses = result.IPAddresses[:64]
	}
	if len(result.MACAddresses) > 64 {
		result.MACAddresses = result.MACAddresses[:64]
	}
	return result
}
