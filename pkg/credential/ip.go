package credential

import (
	"errors"
	"net"
	"strings"

	"github.com/rs/zerolog"
)

func IsIPAllowed(ip string, allowedList, blockedList []string) bool {
	// Ưu tiên block trước
	for _, blocked := range blockedList {
		if strings.HasPrefix(ip, blocked) {
			return false
		}
	}
	if len(allowedList) == 0 {
		return true // Nếu không cấu hình Allowed thì cho qua tất
	}
	for _, allowed := range allowedList {
		if strings.HasPrefix(ip, allowed) {
			return true
		}
	}
	return false
}

func IsIPAllowedCIDR(ipStr string, allowedNets, blockedNets []*net.IPNet) bool {
	ip := net.ParseIP(ipStr)
	if ip == nil {
		return false
	}

	for _, net := range blockedNets {
		if net.Contains(ip) {
			return false
		}
	}

	if len(allowedNets) == 0 {
		return true // nếu không cấu hình, cho phép tất cả
	}

	for _, net := range allowedNets {
		if net.Contains(ip) {
			return true
		}
	}

	return false
}

func ParseCIDRs(cidrs []string) ([]*net.IPNet, error) {
	var result []*net.IPNet
	for _, cidr := range cidrs {
		if !strings.Contains(cidr, "/") {
			// IP đơn, tự chuyển thành /32 hoặc /128
			cidr += "/32"
		}
		_, ipNet, err := net.ParseCIDR(cidr)
		if err != nil {
			return nil, err
		}
		result = append(result, ipNet)
	}
	return result, nil
}

func NewFilteredDialer(baseDial func(network, addr string) (net.Conn, error), allowed, blocked []*net.IPNet, logger *zerolog.Logger) func(network, addr string) (net.Conn, error) {
	return func(network, addr string) (net.Conn, error) {
		host, _, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, err
		}

		ipAddrs, err := net.LookupIP(host)
		if err != nil {
			return nil, err
		}

		for _, ip := range ipAddrs {
			if !IsIPAllowedCIDR(ip.String(), allowed, blocked) {
				logger.Warn().Msgf("Blocked destination IP: %s", ip.String())
				return nil, errors.New("destination IP is blocked")
			}
		}

		return baseDial(network, addr)
	}
}
