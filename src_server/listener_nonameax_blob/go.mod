module nonameax/listener_blob

go 1.26.5

require (
	github.com/Adaptix-Framework/axc2/v2 v2.0.14
	github.com/Azure/azure-sdk-for-go/sdk/storage/azblob v1.3.2
	nonameax/naxwire v0.0.0
)

require (
	github.com/Adaptix-Framework/axsafe v0.0.0-20260712144531-7ba271ad9303 // indirect
	github.com/Azure/azure-sdk-for-go/sdk/azcore v1.11.1 // indirect
	github.com/Azure/azure-sdk-for-go/sdk/internal v1.5.2 // indirect
	github.com/golang-jwt/jwt/v5 v5.3.1 // indirect
	golang.org/x/crypto v0.56.0 // indirect
	golang.org/x/net v0.58.0 // indirect
	golang.org/x/text v0.41.0 // indirect
)

replace nonameax/naxwire => ../internal/naxwire
