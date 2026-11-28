package main

import (
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"sort"
)

type networkIdentity struct {
	IPAddresses  []string `json:"ip_addresses"`
	MACAddresses []string `json:"mac_addresses"`
}

func readNetworkIdentity(w http.ResponseWriter, r *http.Request) (*networkIdentity, error) {
	var report struct {
		Network *networkIdentity `json:"network"`
	}
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16384))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&report); err != nil {
		if errors.Is(err, io.EOF) {
			return nil, nil
		}
		return nil, err
	}
	if decoder.Decode(new(any)) != io.EOF {
		return nil, errors.New("unexpected heartbeat data")
	}
	if report.Network == nil {
		return nil, nil
	}
	result := report.Network
	if len(result.IPAddresses) > 64 || len(result.MACAddresses) > 64 || result.IPAddresses == nil || result.MACAddresses == nil {
		return nil, errors.New("invalid network identity")
	}
	ips, macs := map[string]bool{}, map[string]bool{}
	for _, value := range result.IPAddresses {
		address, err := netip.ParseAddr(value)
		if err != nil || address.Zone() != "" || !address.IsGlobalUnicast() || address.IsLoopback() {
			return nil, errors.New("invalid IP address")
		}
		ips[address.Unmap().String()] = true
	}
	for _, value := range result.MACAddresses {
		mac, err := net.ParseMAC(value)
		if err != nil || len(mac) != 6 || mac[0]&1 != 0 || mac.String() == "00:00:00:00:00:00" {
			return nil, errors.New("invalid MAC address")
		}
		macs[mac.String()] = true
	}
	result.IPAddresses = []string{}
	result.MACAddresses = []string{}
	for value := range ips {
		result.IPAddresses = append(result.IPAddresses, value)
	}
	for value := range macs {
		result.MACAddresses = append(result.MACAddresses, value)
	}
	sort.Strings(result.IPAddresses)
	sort.Strings(result.MACAddresses)
	return result, nil
}
