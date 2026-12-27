//go:build !linux

package device

import (
	"github.com/wireguild/wireguard-go/conn"
	"github.com/wireguild/wireguard-go/rwcancel"
)

func (device *Device) startRouteListener(_ conn.Bind) (*rwcancel.RWCancel, error) {
	return nil, nil
}
