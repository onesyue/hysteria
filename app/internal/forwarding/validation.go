package forwarding

import (
	"errors"
	"reflect"
)

var (
	errInvalidRemote = errors.New("转发目标地址或端口无效")
	errNilClient     = errors.New("转发客户端不能为空")
	errNilConn       = errors.New("转发连接不能为空")
)

// A net interface can hold a typed nil pointer even when it is not itself nil.
func isNil(v any) bool {
	value := reflect.ValueOf(v)
	return v == nil || (value.Kind() == reflect.Pointer && value.IsNil())
}
