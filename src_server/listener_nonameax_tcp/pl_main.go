package main

import (
	"crypto/aes"
	"crypto/cipher"
	"encoding/hex"
	"encoding/json"
	"fmt"

	adaptix "github.com/Adaptix-Framework/axc2/v2"
)

// aesCBCDecrypt tries to decrypt ciphertext with key using AES-128-CBC.
// Ciphertext format: [IV(16)][encrypted_data]. Returns error if
// key is wrong (invalid PKCS7 padding).
func aesCBCDecrypt(key, ct []byte) ([]byte, error) {
	if len(ct) < 32 || len(ct)%16 != 0 {
		return nil, fmt.Errorf("bad ct len")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	iv := ct[:16]
	enc := ct[16:]
	dst := make([]byte, len(enc))
	cipher.NewCBCDecrypter(block, iv).CryptBlocks(dst, enc)
	pad := int(dst[len(dst)-1])
	if pad < 1 || pad > 16 || pad > len(dst) {
		return nil, fmt.Errorf("bad padding")
	}
	for i := 0; i < pad; i++ {
		if dst[len(dst)-1-i] != byte(pad) {
			return nil, fmt.Errorf("bad padding")
		}
	}
	return dst[:len(dst)-pad], nil
}

type PluginListener struct{}

type extenderListener struct {
	name       string
	bindHost   string
	port       string
	encryptKey []byte
}

var (
	Ts              adaptix.Teamserver
	ModuleDir       string
	ListenerDataDir string
)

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

func (p *PluginListener) Create(name, config string, customData []byte) (adaptix.ExtenderListener, adaptix.ListenerData, []byte, error) {
	var cfg struct {
		BindHost   string `json:"bind_host"`
		Port       string `json:"port"`
		EncryptKey string `json:"encrypt_key"`
	}
	if err := json.Unmarshal([]byte(config), &cfg); err != nil {
		return nil, adaptix.ListenerData{}, nil, fmt.Errorf("tcp listener: parse config: %w", err)
	}
	if cfg.BindHost == "" {
		cfg.BindHost = "0.0.0.0"
	}
	if cfg.Port == "" {
		cfg.Port = "7443"
	}
	if cfg.EncryptKey == "" {
		return nil, adaptix.ListenerData{}, nil, fmt.Errorf("tcp listener: encrypt_key required")
	}
	keyBytes, err := hex.DecodeString(cfg.EncryptKey)
	if err != nil || len(keyBytes) != 16 {
		return nil, adaptix.ListenerData{}, nil, fmt.Errorf("tcp listener: encrypt_key must be 32 hex chars (16 bytes)")
	}

	listenerData := adaptix.ListenerData{
		Name:      name,
		BindHost:  cfg.BindHost,
		BindPort:  cfg.Port,
		AgentAddr: cfg.BindHost + ":" + cfg.Port,
		Protocol:  "bind_tcp",
		Type:      "internal",
		Status:    "running",
	}

	ext := &extenderListener{
		name:       name,
		bindHost:   cfg.BindHost,
		port:       cfg.Port,
		encryptKey: keyBytes,
	}
	return ext, listenerData, []byte(config), nil
}

func (a *extenderListener) Start() error {
	return nil
}

func (a *extenderListener) Stop() error {
	return nil
}

func (a *extenderListener) Edit(config string) (adaptix.ListenerData, []byte, error) {
	listenerData := adaptix.ListenerData{
		Name:      a.name,
		BindHost:  a.bindHost,
		BindPort:  a.port,
		AgentAddr: a.bindHost + ":" + a.port,
		Protocol:  "bind_tcp",
		Type:      "internal",
		Status:    "running",
	}
	return listenerData, []byte(config), nil
}

func (a *extenderListener) GetProfile() ([]byte, error) {
	profile := map[string]any{
		"transport":   "tcp",
		"bind_host":   a.bindHost,
		"port":        a.port,
		"encrypt_key": hex.EncodeToString(a.encryptKey),
	}
	return json.Marshal(profile)
}

// InternalHandler processes beats arriving from parent agents (pivoted).
//
// When a parent agent (HTTP/SMB/Blob/TCP) links to a NoNameAx TCP child via
// CMD_LINK, the parent reads the child's beat from the TCP socket and forwards
// it to the server as pivot data.  The server strips the link-type and
// watermark, then passes the remaining data to this method:
//
//   data = [sessionId(16)][ciphertext]
//
// If the agent is already registered (heartbeat/result), return its ID.
// Otherwise, build beatWithId and call TsAgentCreate.
//
// Beat format for new TCP child coming from a parent:
//   Beat from parent's CMD_LINK result: [linkType(1)][wm(4LE)][sessionId(16)][encrypted]
//   Server strips linkType + wm → passes [sessionId(16)][encrypted] to InternalHandler.
//
func (a *extenderListener) InternalHandler(data []byte) (int64, error) {
	if Ts == nil {
		return 0, fmt.Errorf("tcp listener: teamserver not available")
	}

	// Beat format v1 (connect-out / old bind): [sessionId(16)][ciphertext]
	// Beat format v2 (bind pivot):             [aes_key(16)][sessionId(16)][ciphertext]
	//
	// Detect v2 by checking if data is long enough and trying v2 sessionId first.
	// If the agent already exists under v1 parsing, use v1.

	var beaconID, encryptKey, ciphertext []byte

	if len(data) >= 33 {
		// Try v2: [aes_key(16)][sessionId(16)][ciphertext]
		candidateKey := data[:16]
		candidateSid := data[16:32]
		candidateCiph := data[32:]

		if _, exists := Ts.TsAgentIdByUID(candidateSid); exists {
			// Known agent with v2 layout — heartbeat
			beaconID = candidateSid
			encryptKey = candidateKey
			ciphertext = candidateCiph
		} else if _, exists2 := Ts.TsAgentIdByUID(data[:16]); exists2 {
			// v1 fallback: first 16 bytes are sessionId
			beaconID = data[:16]
			encryptKey = a.encryptKey
			ciphertext = data[16:]
		} else {
			// New agent — try v2 first (bind agents embed their own key),
			// fall back to v1 (shared listener encryptKey) if v2 fails.
			// Validate decrypted plaintext starts with REGISTER frame (0x01)
			// to avoid PKCS7 padding false positives (~6% with wrong key).
			if pt, err2 := aesCBCDecrypt(candidateKey, candidateCiph); err2 == nil && len(pt) >= 6 && pt[0] == 0x01 {
				// v2 decryption succeeded + valid REGISTER frame
				beaconID = candidateSid
				encryptKey = candidateKey
				ciphertext = candidateCiph
			} else {
				v1Ciph := data[16:]
				if pt1, err := aesCBCDecrypt(a.encryptKey, v1Ciph); err == nil && len(pt1) >= 6 && pt1[0] == 0x01 {
					// v1 decryption succeeded + valid REGISTER frame
					beaconID = data[:16]
					encryptKey = a.encryptKey
					ciphertext = v1Ciph
				} else {
					return 0, fmt.Errorf("tcp listener: cannot decrypt beat (tried v2 and v1)")
				}
			}
		}
	} else if len(data) >= 17 {
		// v1: [sessionId(16)][ciphertext]
		beaconID = data[:16]
		encryptKey = a.encryptKey
		ciphertext = data[16:]
	} else {
		return 0, fmt.Errorf("tcp listener: data too short (%d)", len(data))
	}

	Ts.TsLogAdd(adaptix.LogStatusInfo, 1, "NoNameAx-TCP", "", "InternalHandler: listener=%s beaconID=%s dataLen=%d", a.name, string(beaconID), len(data))

	// Check if agent already exists (heartbeat / result)
	if agentId, exists := Ts.TsAgentIdByUID(beaconID); exists {
		Ts.TsLogAdd(adaptix.LogStatusInfo, 1, "NoNameAx-TCP", "", "InternalHandler: agent exists id=%d", agentId)
		return agentId, nil
	}

	// New agent — REGISTER beat
	// Build beatWithId: [beaconID(16)][aesKey(16)][ciphertext]
	beatWithId := make([]byte, 16+16+len(ciphertext))
	copy(beatWithId[:16], beaconID)
	copy(beatWithId[16:32], encryptKey)
	copy(beatWithId[32:], ciphertext)

	agentData, err := Ts.TsAgentCreate("a04a4178", beaconID, beatWithId, a.name, "", false)
	if err != nil {
		return 0, fmt.Errorf("tcp listener: TsAgentCreate: %w", err)
	}
	Ts.TsLogAdd(adaptix.LogStatusSuccess, 1, "NoNameAx-TCP", "", "InternalHandler: agent created id=%d", agentData.Id)
	return agentData.Id, nil
}

func main() {}
