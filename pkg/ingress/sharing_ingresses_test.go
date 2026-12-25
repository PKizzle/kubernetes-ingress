package ingress

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/haproxytech/kubernetes-ingress/pkg/store"
	"github.com/haproxytech/kubernetes-ingress/pkg/utils"
)

func TestSharingIngressesAreThoseOfThisControllerOnTheSamePort(t *testing.T) {
	k := store.NewK8sStore(utils.OSArgs{})
	ns := k.GetNamespace("ns")
	ns.Services["svc"] = &store.Service{Namespace: "ns", Name: "svc", Ports: []store.ServicePort{{Name: "http", Port: 80}, {Name: "admin", Port: 81}}}
	k.IngressClasses["mine"] = &store.IngressClass{Name: "mine", Controller: "haproxy.org/ingress-controller/mine"}
	k.IngressClasses["theirs"] = &store.IngressClass{Name: "theirs", Controller: "haproxy.org/ingress-controller/theirs"}
	add := func(name, class string, port int64, annotations map[string]string) *store.Ingress {
		ing := &store.Ingress{Status: store.ADDED, IngressCore: store.IngressCore{
			Namespace: "ns", Name: name, Class: class, Annotations: annotations,
			Rules: map[string]*store.IngressRule{"": {Paths: map[string]*store.IngressPath{
				"/": {SvcNamespace: "ns", SvcName: "svc", SvcPortInt: port},
			}}},
		}}
		k.EventIngress(ns, ing, "", "")
		return ing
	}
	owner := add("owner", "mine", 80, nil)
	same := add("same", "mine", 80, nil)
	add("other-class", "theirs", 80, nil)
	add("other-port", "mine", 81, nil)
	add("standalone", "mine", 80, map[string]string{"standalone-backend": "true"})

	sharing := New(owner, "mine", false, nil).sharingIngresses(k, owner.Rules[""].Paths["/"], "ns_svc_svc_http")

	require.Equal(t, []*store.Ingress{same}, sharing)
}
