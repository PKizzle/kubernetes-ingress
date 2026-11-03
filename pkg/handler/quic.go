package handler

import (
	"errors"
	"fmt"

	"github.com/haproxytech/client-native/v6/models"
	"github.com/haproxytech/kubernetes-ingress/pkg/annotations"
	"github.com/haproxytech/kubernetes-ingress/pkg/annotations/common"
	"github.com/haproxytech/kubernetes-ingress/pkg/haproxy"
	"github.com/haproxytech/kubernetes-ingress/pkg/haproxy/instance"
	"github.com/haproxytech/kubernetes-ingress/pkg/haproxy/rules"
	"github.com/haproxytech/kubernetes-ingress/pkg/store"
	"github.com/haproxytech/kubernetes-ingress/pkg/utils"
)

const (
	QUIC4BIND = "quicv4"
	QUIC6BIND = "quicv6"
)

type Quic struct {
	AddrIPv4         string
	AddrIPv6         string
	CertDir          string
	MaxAge           string
	QuicAnnouncePort int64
	QuicBindPort     int64
	IPv4             bool
	IPv6             bool
	Enabled          bool
}

func (q *Quic) enableQUIC(h haproxy.HAProxy) error {
	var binds []models.Bind
	var bindIPv4Exists, bindIPv6Exists bool

	err := q.altSvcRule(h)
	if err != nil {
		return err
	}

	existingBinds, err := h.FrontendBindsGet(h.FrontHTTPS)
	if err != nil {
		return err
	}

	if q.IPv4 || q.IPv6 {
		for _, existingBind := range existingBinds {
			if existingBind.Name == QUIC4BIND {
				bindIPv4Exists = true
			}
			if existingBind.Name == QUIC6BIND {
				bindIPv6Exists = true
			}
		}
	}

	addBind := func(addr string, bindName string, v4v6 bool) {
		binds = append(binds, models.Bind{
			Name:    bindName,
			Address: addr,
			Port:    utils.PtrInt64(q.QuicBindPort),
			BindParams: models.BindParams{
				Ssl:            true,
				SslCertificate: q.CertDir,
				Alpn:           "h3",
				V4v6:           v4v6,
				QuicCcAlgo:     "bbr",
			},
		})
	}

	if q.IPv4 && !bindIPv4Exists {
		addBind("quic4@"+q.AddrIPv4, QUIC4BIND, false)
	}
	if q.IPv6 && !bindIPv6Exists {
		addBind("quic6@"+q.AddrIPv6, QUIC6BIND, true)
	}

	for _, bind := range binds {
		err = h.FrontendBindCreate(h.FrontHTTPS, bind)
		if err != nil {
			return err
		}
	}

	if len(binds) > 0 {
		instance.Reload("QUIC enabled")
	}
	return nil
}

func (q *Quic) disableQUIC(h haproxy.HAProxy) error {
	var bindv4Present, bindv6Present bool
	binds, err := h.FrontendBindsGet(h.FrontHTTPS)
	if err != nil {
		return err
	}

	for _, bind := range binds {
		bindv4Present = bindv4Present || bind.Name == QUIC4BIND
		bindv6Present = bindv6Present || bind.Name == QUIC6BIND
	}

	var errs []error
	var changed bool
	if q.IPv6 && bindv6Present {
		if delErr := h.FrontendBindDelete(h.FrontHTTPS, QUIC6BIND); delErr != nil {
			errs = append(errs, delErr)
		} else {
			changed = true
		}
	}
	if q.IPv4 && bindv4Present {
		if delErr := h.FrontendBindDelete(h.FrontHTTPS, QUIC4BIND); delErr != nil {
			errs = append(errs, delErr)
		} else {
			changed = true
		}
	}

	if changed {
		instance.Reload("QUIC disabled")
	}
	return errors.Join(errs...)
}

func (q *Quic) altSvcRule(h haproxy.HAProxy) error {
	logger.Debug("quic redirect rule to be created")
	errRedirect := h.AddRule(h.FrontHTTPS, rules.RequestRedirectQuic{}, false)
	logger.Debug("quic set header rule to be created")
	errSetHdr := h.AddRule(h.FrontHTTPS, rules.SetHdr{
		HdrName:   "alt-svc",
		Response:  true,
		HdrFormat: fmt.Sprintf("\"h3=\\\":%d\\\"; ma="+q.MaxAge+"\"", q.QuicAnnouncePort),
	}, false)
	return errors.Join(errRedirect, errSetHdr)
}

func (q *Quic) Update(k store.K8s, h haproxy.HAProxy, a annotations.Annotations) error {
	if !q.Enabled {
		logger.Debug("Cannot proceed with QUIC update, it is disabled")
		return nil
	}

	// ssl-offload
	sslOffloadEnabled := h.FrontendSSLOffloadEnabled(h.FrontHTTPS)
	if !sslOffloadEnabled {
		logger.Warning("QUIC requires SSL offload to be enabled")
		logger.Error(q.disableQUIC(h))
		return nil
	}

	if common.IsSet("quic-alt-svc-max-age", k.ConfigMaps.Main.Annotations) {
		utils.Once("deprecation-quic-alt-svc-max-age", func() {
			logger.Warningf("DEPRECATED: annotation %q will be removed in a future version", "quic-alt-svc-max-age")
		})
	}
	maxAge := common.GetValue("quic-alt-svc-max-age", k.ConfigMaps.Main.Annotations)
	updatedMaxAge := maxAge != q.MaxAge
	if updatedMaxAge {
		instance.Reload("QUIC max age updated from %s to %s", q.MaxAge, maxAge)
		q.MaxAge = maxAge
	}

	nsSslCertificateAnn, nameSslCertificateAnn, err := common.GetK8sPath("ssl-certificate", k.ConfigMaps.Main.Annotations)
	if err != nil || (nameSslCertificateAnn == "") {
		logger.Error(q.disableQUIC(h))
		return nil
	}

	namespaceSslCertificate := k.Namespaces[nsSslCertificateAnn]
	var sslSecret *store.Secret
	if namespaceSslCertificate != nil {
		sslSecret = namespaceSslCertificate.Secret[nameSslCertificateAnn]
	}

	if sslSecret == nil || sslSecret.Status == store.DELETED {
		logger.Error(q.disableQUIC(h))
		return nil
	}

	logger.Error(q.enableQUIC(h))

	return nil
}
