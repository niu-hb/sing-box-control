#!/usr/bin/env python3
"""Apply the sbc-core hooks to the pinned sing-box checkout and its vendored deps."""
from pathlib import Path
import sys


SOURCE = Path(__file__).resolve().parents[1]
UPSTREAM = 'github.com/sagernet/sing-box'


def patch(root, path, replacements):
    file = root / path
    source = file.read_text(encoding='utf-8')
    for before, after, count in replacements:
        if source.count(before) != count:
            raise RuntimeError(f'{path}: expected {count} occurrences of {before!r}')
        source = source.replace(before, after)
    file.write_text(source, encoding='utf-8', newline='\n')


def fix_vless(root):
    patch(root, 'vendor/github.com/sagernet/sing-vmess/vless/service.go', [
        ('type Service[T comparable] struct {', 'type Service[T comparable] struct {\n\tAuthorize func(context.Context, [16]byte, net.Conn) (context.Context, string, func(), bool)', 1),
        ('onClose N.CloseHandlerFunc) error {\n\trequest', 'onClose N.CloseHandlerFunc) (result error) {\n\trequest', 1),
        ('''\tif !loaded {
\t\treturn E.New("unknown UUID: ", uuid.FromBytesOrNil(request.UUID[:]))
\t}
\tctx = auth.ContextWithUser(ctx, user)
\tuserFlow := s.userFlow[user]''', '''\tuserFlow := s.userFlow[user]
\tif s.Authorize != nil {
\t\tvar release func()
\t\tctx, userFlow, release, loaded = s.Authorize(ctx, request.UUID, conn)
\t\tif loaded {
\t\t\tonClose = N.AppendClose(onClose, func(error) { release() })
\t\t\tdefer func() { if result != nil { release() } }()
\t\t}
\t} else {
\t\tctx = auth.ContextWithUser(ctx, user)
\t}
\tif !loaded { return E.New("VLESS user not authorized") }''', 1),
        ('return vmess.HandleMuxConnection(ctx, conn, source, s.handler)', '''err := vmess.HandleMuxConnection(ctx, conn, source, s.handler)
\t\tif s.Authorize != nil && onClose != nil { onClose(err) }
\t\treturn err''', 1),
    ])
    patch(root, 'protocol/vless/inbound.go', [
        ('"context"', f'"context"\n\t"{UPSTREAM}/internal/sbccore"', 1),
        ('\tinbound.service = service', '''\tif runtime := sbccore.FromContext(ctx); runtime != nil {
\t\truntime.Register(tag, C.TypeVLESS, options.ListenPort)
\t\tvar flow string
\t\tif len(options.Users) > 0 { flow = options.Users[0].Flow } else if options.TLS != nil && options.TLS.Reality != nil && options.TLS.Reality.Enabled { flow = "xtls-rprx-vision" }
\t\tfor _, user := range options.Users { if user.Flow != flow { return nil, E.New("managed VLESS inbound requires a single flow") } }
\t\tservice.Authorize = func(ctx context.Context, key [16]byte, conn net.Conn) (context.Context, string, func(), bool) {
\t\t\tctx, _, release, ok := runtime.Authenticate(ctx, C.TypeVLESS, string(key[:]), func() { _ = conn.Close() })
\t\t\treturn ctx, flow, release, ok
\t\t}
\t}
\tinbound.service = service''', 1),
        ('''\tuserIndex, loaded := auth.UserFromContext[int](ctx)
\tif !loaded {''', '''\tmanaged, _ := sbccore.User(ctx)
\tuserIndex, loaded := auth.UserFromContext[int](ctx)
\tif !loaded && managed == "" {''', 2),
        ('\tuser := h.users[userIndex].Name', '''\tuser := managed
\tif user == "" { user = h.users[userIndex].Name }''', 2),
    ])


def fix_anytls(root):
    patch(root, 'vendor/github.com/anytls/sing-anytls/service.go', [
        ('type Service struct {', '''type Service struct {
\tAuthorize func(context.Context, [32]byte, net.Conn) (context.Context, string, func(), bool)''', 1),
        ('if user, ok := s.users[passwordSha256]; ok {', '''user, ok := s.users[passwordSha256]
\tif s.Authorize != nil {
\t\tvar release func()
\t\tctx, user, release, ok = s.Authorize(ctx, passwordSha256, conn)
\t\tif ok { defer release() }
\t}
\tif ok {''', 1),
    ])
    patch(root, 'protocol/anytls/inbound.go', [
        ('"context"', f'"context"\n\t"{UPSTREAM}/internal/sbccore"', 1),
        ('\tinbound.service = service', '''\tif runtime := sbccore.FromContext(ctx); runtime != nil {
\t\truntime.Register(tag, C.TypeAnyTLS, options.ListenPort)
\t\tservice.Authorize = func(ctx context.Context, key [32]byte, conn net.Conn) (context.Context, string, func(), bool) {
\t\t\treturn runtime.Authenticate(ctx, C.TypeAnyTLS, string(key[:]), func() { _ = conn.Close() })
\t\t}
\t}
\tinbound.service = service''', 1),
    ])


def fix_hysteria(root):
    patch(root, 'vendor/github.com/sagernet/sing-quic/hysteria2/service.go', [
        ('"sync"', '"sync"\n\t"sync/atomic"', 1),
        ('type Service[U comparable] struct {', '''type Service[U comparable] struct {
\tAuthorize func(context.Context, string, func()) (context.Context, func(), bool)''', 1),
        ('authenticated bool', 'authenticated atomic.Bool\n\tauthLock sync.Mutex', 1),
        ('\t\tif s.authenticated {', '\t\ts.authLock.Lock()\n\t\tdefer s.authLock.Unlock()\n\t\tif s.authenticated.Load() {', 1),
        ('\t\tuser, loaded := s.userMap[request.Auth]', '''\t\tif s.receiveBPS > 0 && s.ignoreClientBandwidth && request.Rx == 0 {
\t\t\ts.masqueradeHandler.ServeHTTP(w, r)
\t\t\treturn
\t\t}
\t\tuser, loaded := s.userMap[request.Auth]
\t\tif s.Authorize != nil {
\t\t\tvar release func()
\t\t\ts.ctx, release, loaded = s.Authorize(s.ctx, request.Auth, func() { _ = s.quicConn.CloseWithError(0, "") })
\t\t\tif loaded { context.AfterFunc(s.quicConn.Context(), release) }
\t\t}''', 1),
        ('s.authenticated = true', 's.authenticated.Store(true)', 1),
        ('!s.authenticated ||', '!s.authenticated.Load() ||', 1),
    ])
    patch(root, 'protocol/hysteria2/inbound.go', [
        ('"context"', f'"context"\n\t"{UPSTREAM}/internal/sbccore"', 1),
        ('\tinbound.service = hysteriaService', '''\tif runtime := sbccore.FromContext(ctx); runtime != nil {
\t\truntime.Register(tag, C.TypeHysteria2, options.ListenPort)
\t\thysteriaService.Authorize = func(ctx context.Context, password string, closeSession func()) (context.Context, func(), bool) {
\t\t\tctx, _, release, ok := runtime.Authenticate(ctx, C.TypeHysteria2, password, closeSession)
\t\t\treturn ctx, release, ok
\t\t}
\t}
\tinbound.service = hysteriaService''', 1),
        ('if userName := h.userNameList[userID]; userName != "" {', '''userName, _ := sbccore.User(ctx)
\tif userName == "" { userName = h.userNameList[userID] }
\tif userName != "" {''', 2),
    ])


def main(root):
    for name in ('protocol', 'sbccore'):
        dest = root / 'internal' / name
        dest.mkdir(parents=True, exist_ok=True)
        for file in (SOURCE / 'internal' / name).glob('*.go'):
            dest.joinpath(file.name).write_text(file.read_text(encoding='utf-8').replace('sing-box-control/internal/', UPSTREAM + '/internal/'), encoding='utf-8', newline='\n')
    target = root / 'cmd/sing-box/sbc_core.go'
    target.write_bytes((SOURCE / 'scripts/sbc-core-hook.go.txt').read_bytes())
    patch(root, 'cmd/sing-box/cmd.go', [('Use:              "sing-box"', 'Use:              "sbc-core"', 1)])
    patch(root, 'cmd/sing-box/cmd_version.go', [
        ('current version of sing-box', 'current version of sbc-core', 1),
        ('"sing-box version "', '"sbc-core version "', 1),
    ])
    patch(root, 'cmd/sing-box/cmd_check.go', [
        ('\tinstance, err := box.New', '''\tctx, _, err = prepareSBC(ctx, options)
\tif err != nil { cancel(); return err }
\tinstance, err := box.New''', 1),
    ])
    patch(root, 'cmd/sing-box/cmd_run.go', [
        ('\tinstance, err := box.New', '''\tctx, runtime, err := prepareSBC(ctx, options)
\tif err != nil { cancel(); return nil, nil, err }
\tinstance, err := box.New''', 1),
        ('\terr = instance.Start()', '''\tinstance.Router().AppendTracker(sbcTrafficTracker{})
\terr = instance.Start()''', 1),
        ('\treturn instance, cancel, nil', '''\tif err = serveSBC(ctx, runtime); err != nil {
\t\tcancel()
\t\treturn nil, nil, errors.Join(err, instance.Close())
\t}
\treturn instance, cancel, nil''', 1),
        ('"context"', '"context"\n\t"errors"', 1),
    ])
    fix_vless(root)
    fix_anytls(root)
    fix_hysteria(root)


if __name__ == '__main__':
    main(Path(sys.argv[1]).resolve(strict=True))
