package main

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"time"

	adaptix "github.com/Adaptix-Framework/axc2/v2"
	"github.com/Azure/azure-sdk-for-go/sdk/storage/azblob"
)

type PluginListener struct{}

type extenderListener struct {
	name string
	srv  *blobServer
}

var (
	Ts              adaptix.Teamserver
	ModuleDir       string
	ListenerDataDir string
)

const naxBlobLogSource = "NoNameAx-Blob"

func blobLogInfo(format string, args ...any) {
	if Ts != nil {
		Ts.TsLogAdd(adaptix.LogStatusInfo, 1, naxBlobLogSource, "", format, args...)
	} else {
		fmt.Printf("[NoNameAx-Blob] [*] "+format+"\n", args...)
	}
}

func blobLogOk(format string, args ...any) {
	if Ts != nil {
		Ts.TsLogAdd(adaptix.LogStatusSuccess, 1, naxBlobLogSource, "", format, args...)
	} else {
		fmt.Printf("[NoNameAx-Blob] [+] "+format+"\n", args...)
	}
}

func blobLogErr(format string, args ...any) {
	if Ts != nil {
		Ts.TsLogAdd(adaptix.LogStatusError, 0, naxBlobLogSource, "", format, args...)
	} else {
		fmt.Printf("[NoNameAx-Blob] [-] "+format+"\n", args...)
	}
}

const agentWatermark = "a04a4178"

func (p *PluginListener) Call(operator string, listenerName string, function string, args string) {
	_ = operator
	_ = listenerName
	_ = function
	_ = args
}

func InitPlugin(ts any, moduleDir string, listenerDir string) adaptix.PluginListener {
	ModuleDir = moduleDir
	ListenerDataDir = listenerDir
	Ts = ts.(adaptix.Teamserver)
	return &PluginListener{}
}

type blobListenerCfg struct {
	StorageAccount string  `json:"storage_account"`
	AccessKey      string  `json:"access_key"`
	ContainerName  string  `json:"container_name"`
	SASToken       string  `json:"sas_token"`
	SASExpiryDays  float64 `json:"sas_expiry_days"`
	EncryptKey     string  `json:"encrypt_key"`
	PollInterval   float64 `json:"poll_interval"`
	PollAttempts   float64 `json:"poll_attempts"`
	StaleTTLMin    float64 `json:"stale_ttl_min"`
}

func parseBlobConfig(config string) (*blobServer, error) {
	var cfg blobListenerCfg
	if err := json.Unmarshal([]byte(config), &cfg); err != nil {
		return nil, fmt.Errorf("parse config: %w", err)
	}

	if cfg.StorageAccount == "" {
		return nil, fmt.Errorf("storage_account required")
	}
	if cfg.ContainerName == "" {
		cfg.ContainerName = "sync-data"
	}
	if cfg.EncryptKey == "" {
		return nil, fmt.Errorf("encrypt_key required")
	}
	keyBytes, err := hex.DecodeString(cfg.EncryptKey)
	if err != nil || len(keyBytes) != 16 {
		return nil, fmt.Errorf("encrypt_key must be 32 hex chars (16 bytes)")
	}

	pollIntervalMs := uint32(cfg.PollInterval)
	if pollIntervalMs < 500 {
		pollIntervalMs = 3000
	}
	pollAttempts := uint32(cfg.PollAttempts)
	if pollAttempts < 1 {
		pollAttempts = 15
	}
	sasExpiryDays := int(cfg.SASExpiryDays)
	if sasExpiryDays < 1 {
		sasExpiryDays = 90
	}
	staleTTL := time.Duration(cfg.StaleTTLMin) * time.Minute
	if staleTTL <= 0 {
		staleTTL = 10 * time.Minute
	}

	baseURL := fmt.Sprintf("https://%s.blob.core.windows.net/%s", cfg.StorageAccount, cfg.ContainerName)

	srv := &blobServer{
		storageAccount: cfg.StorageAccount,
		containerName:  cfg.ContainerName,
		accessKey:      cfg.AccessKey,
		sasExpiryDays:  sasExpiryDays,
		encryptKey:     keyBytes,
		pollIntervalMs: pollIntervalMs,
		pollAttempts:   pollAttempts,
		staleTTL:       staleTTL,
		baseURL:        baseURL,
		ts:             Ts,
	}

	if cfg.AccessKey != "" {
		cred, credErr := azblob.NewSharedKeyCredential(cfg.StorageAccount, cfg.AccessKey)
		if credErr != nil {
			return nil, fmt.Errorf("invalid access_key: %w", credErr)
		}
		srv.sharedKeyCred = cred

		token, expiry, genErr := srv.generateSAS(sasExpiryDays)
		if genErr != nil {
			return nil, fmt.Errorf("generate initial SAS: %w", genErr)
		}
		srv.sasToken = token
		srv.sasExpiry = expiry
		blobLogOk("auto-generated SAS, expiry: %s", expiry.Format(time.RFC3339))
	} else if cfg.SASToken != "" {
		srv.sasToken = cfg.SASToken
		srv.sasExpiry = time.Now().UTC().Add(time.Duration(sasExpiryDays) * 24 * time.Hour)
	} else {
		return nil, fmt.Errorf("either access_key or sas_token is required")
	}

	return srv, nil
}

func (p *PluginListener) Create(name, config string, customData []byte) (adaptix.ExtenderListener, adaptix.ListenerData, []byte, error) {
	srv, err := parseBlobConfig(config)
	if err != nil {
		return nil, adaptix.ListenerData{}, nil, fmt.Errorf("blob listener: %w", err)
	}
	srv.name = name

	listenerData := adaptix.ListenerData{
		Name:      name,
		BindHost:  "",
		BindPort:  "",
		AgentAddr: srv.baseURL,
		Protocol:  "blob",
		Type:      "external",
		Status:    "stopped",
	}

	return &extenderListener{name: name, srv: srv}, listenerData, []byte(config), nil
}

func (a *extenderListener) Start() error {
	return a.srv.start()
}

func (a *extenderListener) Stop() error {
	return a.srv.stop()
}

func (a *extenderListener) Edit(config string) (adaptix.ListenerData, []byte, error) {
	newSrv, err := parseBlobConfig(config)
	if err != nil {
		return adaptix.ListenerData{}, nil, fmt.Errorf("blob listener edit: %w", err)
	}
	newSrv.name = a.name

	wasRunning := a.srv.cancel != nil
	if wasRunning {
		_ = a.srv.stop()
	}

	newSrv.agentIDMap = a.srv.agentIDMap
	a.srv = newSrv

	if wasRunning {
		if startErr := a.srv.start(); startErr != nil {
			return adaptix.ListenerData{}, nil, fmt.Errorf("blob listener restart: %w", startErr)
		}
	}

	listenerData := adaptix.ListenerData{
		Name:      a.name,
		BindHost:  "",
		BindPort:  "",
		AgentAddr: a.srv.baseURL,
		Protocol:  "blob",
		Type:      "external",
		Status:    "running",
	}
	blobLogOk("edited: %s (poll=%dms, stale_ttl=%s)", a.name, a.srv.pollIntervalMs, a.srv.staleTTL)
	return listenerData, []byte(config), nil
}

func (a *extenderListener) GetProfile() ([]byte, error) {
	return a.srv.profileJSON()
}

func (a *extenderListener) InternalHandler(data []byte) (int64, error) {
	blobLogInfo("InternalHandler: data len=%d", len(data))
	if len(data) < 17 {
		return 0, fmt.Errorf("InternalHandler: data too short (%d)", len(data))
	}
	beaconID := string(data[:16])
	blobLogInfo("InternalHandler: beaconID=%s dataLen=%d keyPrefix=%x", beaconID, len(data), a.srv.encryptKey[:4])

	if a.srv.ts != nil {
		if id, found := a.srv.ts.TsAgentIdByUID([]byte(beaconID)); found {
			blobLogInfo("InternalHandler: agent already exists, returning %d", id)
			a.srv.agentIDMap.Store(beaconID, id)
			return id, nil
		}
	}

	ciphertext := data[16:]
	beatWithId := make([]byte, 16+16+len(ciphertext))
	copy(beatWithId[:16], beaconID)
	copy(beatWithId[16:32], a.srv.encryptKey)
	copy(beatWithId[32:], ciphertext)

	agentData, err := a.srv.ts.TsAgentCreate(agentWatermark, []byte(beaconID), beatWithId, a.name, "0.0.0.0", false)
	if err != nil {
		blobLogErr("InternalHandler: TsAgentCreate failed: %v", err)
		return 0, fmt.Errorf("InternalHandler: TsAgentCreate: %w", err)
	}
	blobLogOk("InternalHandler: child agent created id=%d", agentData.Id)
	a.srv.agentIDMap.Store(beaconID, agentData.Id)
	return agentData.Id, nil
}

func main() {}
