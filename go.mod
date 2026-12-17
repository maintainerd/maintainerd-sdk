module github.com/maintainerd/sdk

go 1.26.6

require (
	github.com/golang-jwt/jwt/v5 v5.3.1
	// TODO(ECO-040): pseudo-version of maintainerd-auth main at 7b1463e (PR #125 merged). Bump to
	// the first api/vX.Y.Z tag once auth cuts a release.
	github.com/maintainerd/maintainerd-auth/api v0.0.0-20261217024618-7b1463e972e6
	google.golang.org/grpc v1.83.2
	google.golang.org/protobuf v1.36.12
)

require (
	golang.org/x/net v0.64.0 // indirect
	golang.org/x/sys v0.50.0 // indirect
	golang.org/x/text v0.44.0 // indirect
	google.golang.org/genproto/googleapis/rpc v0.0.0-20260803160001-6ac0973c030d // indirect
)
