// SPDX-License-Identifier: BSD-2-Clause
package main

// RegisterPeerV1 wire fields used by this client. The independent mock server
// uses Mullvad's full published bindings to test interoperability.
// https://github.com/mullvad/rsw-proto/blob/22e2b2ff31b3/ephemeralpeer/ephemeralpeer.proto
const registerMethod = "/ephemeralpeer.EphemeralPeer/RegisterPeerV1"

type registration struct {
	Device  []byte    `protobuf:"bytes,1,opt,name=device,proto3"`
	Session []byte    `protobuf:"bytes,2,opt,name=session,proto3"`
	Quantum *kemOffer `protobuf:"bytes,3,opt,name=quantum,proto3"`
}
type kemOffer struct {
	Keys []*kemKey `protobuf:"bytes,1,rep,name=keys,proto3"`
}
type kemKey struct {
	Algorithm string `protobuf:"bytes,1,opt,name=algorithm,proto3"`
	Public    []byte `protobuf:"bytes,2,opt,name=public,proto3"`
}
type registrationReply struct {
	Quantum *kemReply `protobuf:"bytes,1,opt,name=quantum,proto3"`
}
type kemReply struct {
	Ciphertexts [][]byte `protobuf:"bytes,1,rep,name=ciphertexts,proto3"`
}

// gRPC's protobuf codec accepts MessageV1. Leave contents out of diagnostics.
func (*registration) ProtoMessage()       {}
func (*registration) String() string      { return "registration" }
func (r *registration) Reset()            { *r = registration{} }
func (*registrationReply) ProtoMessage()  {}
func (*registrationReply) String() string { return "registration reply" }
func (r *registrationReply) Reset()       { *r = registrationReply{} }
