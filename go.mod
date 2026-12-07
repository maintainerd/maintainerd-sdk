module github.com/maintainerd/sdk

go 1.26.6

require (
	github.com/golang-jwt/jwt/v5 v5.3.1
	// TODO(ECO-040): pseudo-version of maintainerd-auth PR #125 (branch gap-g5-protos). Bump to the
	// first api/vX.Y.Z tag once that PR merges and auth cuts a release.
	github.com/maintainerd/maintainerd-auth/api v0.0.0-20261207011655-d2ae12a75a31
	google.golang.org/grpc v1.83.2
	google.golang.org/protobuf v1.36.12
)

require (
	golang.org/x/net v0.58.0 // indirect
	golang.org/x/sys v0.47.0 // indirect
	golang.org/x/text v0.41.0 // indirect
	google.golang.org/genproto/googleapis/rpc v0.0.0-20260803160001-6ac0973c030d // indirect
)
