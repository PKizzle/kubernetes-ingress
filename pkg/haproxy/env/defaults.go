package env

import (
	"github.com/haproxytech/client-native/v6/models"

	"github.com/haproxytech/kubernetes-ingress/pkg/utils"
)

// SetGlobal will set default values for Global section config.
func SetGlobal(global *models.Global, logTargets *models.LogTargets, env Env) {
	// Enforced values
	// Note: MasterWorker is deprecated in HAProxy 3.3 and will be removed in 3.5.
	// Use -W or -Ws in the startup script instead.
	global.Pidfile = env.PIDFile
	// HAProxy 3.5-dev7 chroots itself whenever it has the privileges and the
	// global section names no chroot. The controller keeps talking to the
	// process over the runtime socket and rewrites certificate and map files
	// that HAProxy re-reads by path at runtime, none of which survives a
	// chroot. "/" is the documented way to ask for no chroot at all, and it
	// has to be set here rather than in haproxy.cfg: the global section is
	// rebuilt from scratch on every sync, so a directive that only exists on
	// disk would be dropped and then re-diffed on every pass.
	if global.Chroot == "" {
		global.Chroot = "/"
	}
	runtimeAPIs := []*models.RuntimeAPI{}
	if env.RuntimeSocket != "" {
		runtimeAPIs = append(runtimeAPIs, &models.RuntimeAPI{
			Address: &env.RuntimeSocket,
			BindParams: models.BindParams{
				ExposeFdListeners: true,
				Level:             "admin",
			},
		})
	}
	if len(global.RuntimeAPIs) == 0 {
		global.RuntimeAPIs = runtimeAPIs
	} else if *global.RuntimeAPIs[0].Address != env.RuntimeSocket {
		global.RuntimeAPIs = append(runtimeAPIs, global.RuntimeAPIs...)
	}
	// Default values
	if global.StatsTimeout == nil {
		global.StatsTimeout = utils.PtrInt64(36000)
	}

	// SSL options: intentionally left untouched so HAProxy uses its own
	// built-in defaults. Overriding DefaultBindOptions/DefaultBindCiphers
	// broke across HAProxy flavors (OpenSSL, AWS-LC, AWS-LC-FIPS), each of
	// which has a different set of default/permitted ciphers.

	// Tune options
	if global.TuneOptions == nil {
		global.TuneOptions = &models.TuneOptions{}
	}
	if len(*logTargets) == 0 {
		*logTargets = []*models.LogTarget{{
			Address:  "127.0.0.1",
			Facility: "local0",
			Level:    "notice",
		}}
	} else {
		for _, v := range *logTargets {
			if v.Address == "stdout" {
				global.Daemon = false
				break
			}
		}
	}
	if global.HardStopAfter == nil {
		global.HardStopAfter = utils.PtrInt64(1800000) // 30m
	}
	// Resolve the paths that are relative in the generated configuration
	// (patterns/, maps/, errorfiles/) from the configuration directory
	// itself, instead of letting HAProxy derive that directory from each
	// file it parses. Both policies designate the same directory here, but
	// "config" is implemented with a chdir() to the directory of the file
	// being parsed, and HAProxy stays there when a nested configuration file
	// is parsed on the way, as in "filter spoe <name> config <dir>/spoe.cfg"
	// with a spoe.cfg in a subdirectory. Every relative path used further
	// down haproxy.cfg is then resolved from that subdirectory and the whole
	// configuration fails to load.
	global.DefaultPath = &models.GlobalDefaultPath{
		Type: "origin",
		Path: env.CfgDir,
	}
	global.LimitedQuic = true
}

// SetDefaults will set default values for Defaults section config.
func SetDefaults(defaults *models.Defaults) {
	// Enforced values
	// Logging is enforced in DefaultsPushConfiguration method

	// Default values
	if defaults.Dontlognull == "" {
		defaults.Dontlognull = "enabled"
	}
	if defaults.HTTPConnectionMode == "" {
		defaults.HTTPConnectionMode = "http-keep-alive"
	}
	if defaults.HTTPRequestTimeout == nil {
		defaults.HTTPRequestTimeout = utils.PtrInt64(5000) // 5s
	}
	if defaults.ConnectTimeout == nil {
		defaults.ConnectTimeout = utils.PtrInt64(5000) // 5s
	}
	if defaults.QueueTimeout == nil {
		defaults.QueueTimeout = utils.PtrInt64(5000) // 5s
	}
	if defaults.ClientTimeout == nil {
		defaults.ClientTimeout = utils.PtrInt64(50000) // 50s
	}
	if defaults.ServerTimeout == nil {
		defaults.ServerTimeout = utils.PtrInt64(50000) // 50s
	}
	if defaults.TunnelTimeout == nil {
		defaults.TunnelTimeout = utils.PtrInt64(3600000) // 1h
	}
	if defaults.HTTPKeepAliveTimeout == nil {
		defaults.HTTPKeepAliveTimeout = utils.PtrInt64(60000) // 1m
	}
	if defaults.LogFormat == "" {
		defaults.LogFormat = "'%ci:%cp [%tr] %ft %b/%s %TR/%Tw/%Tc/%Tr/%Ta %ST %B %CC %CS %tsc %ac/%fc/%bc/%sc/%rc %sq/%bq %hr %hs \"%HM %[var(txn.base)] %HV\"'"
	}
}
