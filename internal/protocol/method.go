package protocol

import "io"

type MethodRequest struct {
	Ver      byte
	NMethods byte
	Methods  []byte
}

func NewMethodRequest(ver byte, methods []byte) MethodRequest {
	if len(methods) > 255 {
		methods = methods[:255]
	}
	return MethodRequest{
		Ver:      ver,
		NMethods: byte(len(methods)),
		Methods:  methods,
	}
}

func ParseMethodRequest(r io.Reader) (mr MethodRequest, err error) {
	tmp := make([]byte, 2)
	if _, err = io.ReadFull(r, tmp); err != nil {
		return
	}
	mr.Ver, mr.NMethods = tmp[0], tmp[1]
	if mr.Ver != VersionSocks5 {
		return mr, ErrNotSupportVersion
	}
	mr.Methods = make([]byte, mr.NMethods)
	_, err = io.ReadFull(r, mr.Methods)
	return
}

func (sf MethodRequest) Bytes() []byte {
	n := int(sf.NMethods)
	if n > len(sf.Methods) {
		n = len(sf.Methods)
	}
	return append([]byte{sf.Ver, byte(n)}, sf.Methods[:n]...)
}

type MethodReply struct {
	Ver    byte
	Method byte
}

func ParseMethodReply(r io.Reader) (mr MethodReply, err error) {
	tmp := make([]byte, 2)
	if _, err = io.ReadFull(r, tmp); err != nil {
		return
	}
	mr.Ver, mr.Method = tmp[0], tmp[1]
	if mr.Ver != VersionSocks5 {
		return mr, ErrNotSupportVersion
	}
	return
}
