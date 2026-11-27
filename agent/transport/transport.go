// Package agenttransport provides secure communication between the EagleSandbox
// agent and the control plane. It supports multiple transport protocols,
// encryption, authentication, and reconnection logic.
package agenttransport

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

// ---------------------------------------------------------------------------
// Message types
// ---------------------------------------------------------------------------

// MessageType defines the type of transport message.
type MessageType uint8

const (
	MsgTypeHeartbeat    MessageType = 1
	MsgTypeEvent        MessageType = 2
	MsgTypeConfig       MessageType = 3
	MsgTypeCommand      MessageType = 4
	MsgTypeResponse     MessageType = 5
	MsgTypeFileTransfer MessageType = 6
	MsgTypeScreenshot   MessageType = 7
	MsgTypeMemoryDump   MessageType = 8
	MsgTypeAlert        MessageType = 9
	MsgTypeStatus       MessageType = 10
	MsgTypeKeepAlive    MessageType = 11
	MsgTypeAuth         MessageType = 12
	MsgTypeKeyExchange  MessageType = 13
)

// Message represents a transport message.
type Message struct {
	Type      MessageType `json:"type"`
	ID        uint64      `json:"id"`
	Timestamp time.Time   `json:"timestamp"`
	SessionID string      `json:"session_id"`
	Payload   []byte      `json:"payload"`
	Signature []byte      `json:"signature,omitempty"`
	Sequence  uint64      `json:"sequence"`
}

// Header is the fixed-size message header.
type Header struct {
	Magic     uint32      // Magic number for validation
	Version   uint8       // Protocol version
	Type      MessageType // Message type
	Flags     uint8       // Flags (encrypted, compressed, etc.)
	SeqNum    uint64      // Sequence number
	SessionID uint64      // Session identifier
	PayloadLen uint32     // Payload length
	Checksum  uint32      // Header checksum
}

const (
	HeaderSize    = 28
	MagicNumber   = 0x4541474C // "EAGL"
	ProtocolVer   = 3
	FlagEncrypted = 0x01
	FlagCompressed = 0x02
	FlagSigned    = 0x04
)

// ---------------------------------------------------------------------------
// Transport configuration
// ---------------------------------------------------------------------------

// TransportConfig configures the transport layer.
type TransportConfig struct {
	// Connection
	ServerAddr    string        `json:"server_addr"`
	ConnectTimeout time.Duration `json:"connect_timeout"`
	ReconnectDelay time.Duration `json:"reconnect_delay"`
	MaxReconnects  int           `json:"max_reconnects"`

	// Security
	SharedSecret   string        `json:"shared_secret"`
	EncryptionKey  []byte        `json:"-"`
	HMACKey        []byte        `json:"-"`
	EnableEncryption bool        `json:"enable_encryption"`
	EnableSigning    bool        `json:"enable_signing"`

	// Performance
	BufferSize     int           `json:"buffer_size"`
	FlushInterval  time.Duration `json:"flush_interval"`
	MaxBatchSize   int           `json:"max_batch_size"`
	CompressionLevel int         `json:"compression_level"`

	// Heartbeat
	HeartbeatInterval time.Duration `json:"heartbeat_interval"`
	HeartbeatTimeout  time.Duration `json:"heartbeat_timeout"`
}

// DefaultTransportConfig returns default transport configuration.
func DefaultTransportConfig() TransportConfig {
	return TransportConfig{
		ConnectTimeout:    10 * time.Second,
		ReconnectDelay:    5 * time.Second,
		MaxReconnects:     10,
		EnableEncryption:  true,
		EnableSigning:     true,
		BufferSize:        64 * 1024,
		FlushInterval:     100 * time.Millisecond,
		MaxBatchSize:      100,
		CompressionLevel:  3,
		HeartbeatInterval: 5 * time.Second,
		HeartbeatTimeout:  30 * time.Second,
	}
}

// ---------------------------------------------------------------------------
// Transport client
// ---------------------------------------------------------------------------

// Client is the transport client for agent-to-server communication.
type Client struct {
	config    TransportConfig
	conn      net.Conn
	mu        sync.Mutex
	sessionID uint64
	seqNum    uint64
	msgID     uint64

	// Encryption
	aesGCM  cipher.AEAD
	hmacKey []byte

	// State
	connected  atomic.Bool
	sendCh     chan *Message
	recvCh     chan *Message
	closeCh    chan struct{}
	closeOnce  sync.Once

	// Statistics
	stats TransportStats

	// Callbacks
	onMessage func(*Message)
	onConnect func()
	onDisconnect func()
}

// TransportStats contains transport statistics.
type TransportStats struct {
	MessagesSent     uint64 `json:"messages_sent"`
	MessagesReceived uint64 `json:"messages_received"`
	BytesSent        uint64 `json:"bytes_sent"`
	BytesReceived    uint64 `json:"bytes_received"`
	Reconnects       uint64 `json:"reconnects"`
	Errors           uint64 `json:"errors"`
	LastHeartbeat    time.Time `json:"last_heartbeat"`
	LastMessage      time.Time `json:"last_message"`
	Latency          time.Duration `json:"latency"`
}

// NewClient creates a new transport client.
func NewClient(config TransportConfig) *Client {
	c := &Client{
		config:  config,
		sendCh:  make(chan *Message, 1000),
		recvCh:  make(chan *Message, 1000),
		closeCh: make(chan struct{}),
	}

	// Derive encryption keys from shared secret
	if config.EnableEncryption && config.SharedSecret != "" {
		c.deriveKeys()
	}

	return c
}

// deriveKeys derives encryption and HMAC keys from the shared secret.
func (c *Client) deriveKeys() {
	// Use HKDF-like key derivation
	secret := []byte(c.config.SharedSecret)

	// AES key
	h := sha256.New()
	h.Write(secret)
	h.Write([]byte("eagle-transport-encryption-key-v3"))
	c.config.EncryptionKey = h.Sum(nil)

	// HMAC key
	h.Reset()
	h.Write(secret)
	h.Write([]byte("eagle-transport-hmac-key-v3"))
	c.config.HMACKey = h.Sum(nil)
	c.hmacKey = c.config.HMACKey

	// Initialize AES-GCM
	block, err := aes.NewCipher(c.config.EncryptionKey)
	if err != nil {
		return
	}
	c.aesGCM, err = cipher.NewGCM(block)
	if err != nil {
		return
	}
}

// Connect establishes a connection to the server.
func (c *Client) Connect(ctx context.Context) error {
	c.mu.Lock()
	defer c.mu.Unlock()

	timeout := c.config.ConnectTimeout
	if timeout == 0 {
		timeout = 10 * time.Second
	}

	dialer := net.Dialer{Timeout: timeout}
	conn, err := dialer.DialContext(ctx, "tcp", c.config.ServerAddr)
	if err != nil {
		return fmt.Errorf("failed to connect: %w", err)
	}

	c.conn = conn
	c.connected.Store(true)

	// Generate session ID
	c.sessionID = generateSessionID()

	// Perform handshake
	if err := c.handshake(ctx); err != nil {
		conn.Close()
		c.connected.Store(false)
		return fmt.Errorf("handshake failed: %w", err)
	}

	// Start background goroutines
	go c.readLoop()
	go c.writeLoop()
	go c.heartbeatLoop()

	if c.onConnect != nil {
		c.onConnect()
	}

	return nil
}

// handshake performs the connection handshake.
func (c *Client) handshake(ctx context.Context) error {
	// Send auth message
	authPayload := map[string]interface{}{
		"agent_id":   "eagle-agent",
		"version":    "3.0",
		"session_id": c.sessionID,
		"timestamp":  time.Now().Unix(),
		"capabilities": []string{
			"event_streaming",
			"file_transfer",
			"screenshot",
			"memory_dump",
			"command_execution",
		},
	}

	authData, err := json.Marshal(authPayload)
	if err != nil {
		return err
	}

	authMsg := &Message{
		Type:      MsgTypeAuth,
		ID:        c.nextMsgID(),
		Timestamp: time.Now(),
		SessionID: fmt.Sprintf("%d", c.sessionID),
		Payload:   authData,
	}

	if err := c.writeMessage(authMsg); err != nil {
		return fmt.Errorf("failed to send auth: %w", err)
	}

	// Read auth response
	c.conn.SetReadDeadline(time.Now().Add(c.config.ConnectTimeout))
	respMsg, err := c.readMessage()
	if err != nil {
		return fmt.Errorf("failed to read auth response: %w", err)
	}

	if respMsg.Type != MsgTypeAuth {
		return fmt.Errorf("unexpected response type: %d", respMsg.Type)
	}

	// Parse response
	var resp map[string]interface{}
	if err := json.Unmarshal(respMsg.Payload, &resp); err != nil {
		return fmt.Errorf("failed to parse auth response: %w", err)
	}

	if status, ok := resp["status"].(string); ok && status != "ok" {
		return fmt.Errorf("auth rejected: %s", status)
	}

	return nil
}

// Disconnect closes the connection.
func (c *Client) Disconnect() {
	c.closeOnce.Do(func() {
		c.connected.Store(false)
		close(c.closeCh)
		if c.conn != nil {
			c.conn.Close()
		}
		if c.onDisconnect != nil {
			c.onDisconnect()
		}
	})
}

// Send sends a message to the server.
func (c *Client) Send(msg *Message) error {
	if !c.connected.Load() {
		return fmt.Errorf("not connected")
	}

	msg.ID = c.nextMsgID()
	msg.Timestamp = time.Now()
	msg.SessionID = fmt.Sprintf("%d", c.sessionID)
	msg.Sequence = c.nextSeqNum()

	select {
	case c.sendCh <- msg:
		return nil
	case <-c.closeCh:
		return fmt.Errorf("client closed")
	default:
		return fmt.Errorf("send buffer full")
	}
}

// SendEvent is a convenience method to send an event.
func (c *Client) SendEvent(eventType string, data interface{}) error {
	payload, err := json.Marshal(map[string]interface{}{
		"event_type": eventType,
		"data":       data,
		"timestamp":  time.Now().UnixMilli(),
	})
	if err != nil {
		return err
	}

	return c.Send(&Message{
		Type:    MsgTypeEvent,
		Payload: payload,
	})
}

// SetOnMessage sets the message callback.
func (c *Client) SetOnMessage(fn func(*Message)) {
	c.onMessage = fn
}

// SetOnConnect sets the connect callback.
func (c *Client) SetOnConnect(fn func()) {
	c.onConnect = fn
}

// SetOnDisconnect sets the disconnect callback.
func (c *Client) SetOnDisconnect(fn func()) {
	c.onDisconnect = fn
}

// GetStats returns transport statistics.
func (c *Client) GetStats() TransportStats {
	return c.stats
}

// IsConnected returns whether the client is connected.
func (c *Client) IsConnected() bool {
	return c.connected.Load()
}

// ---------------------------------------------------------------------------
// Internal methods
// ---------------------------------------------------------------------------

func (c *Client) writeLoop() {
	ticker := time.NewTicker(c.config.FlushInterval)
	defer ticker.Stop()

	batch := make([]*Message, 0, c.config.MaxBatchSize)

	for {
		select {
		case msg := <-c.sendCh:
			batch = append(batch, msg)
			if len(batch) >= c.config.MaxBatchSize {
				c.flushBatch(batch)
				batch = batch[:0]
			}
		case <-ticker.C:
			if len(batch) > 0 {
				c.flushBatch(batch)
				batch = batch[:0]
			}
		case <-c.closeCh:
			// Flush remaining messages
			if len(batch) > 0 {
				c.flushBatch(batch)
			}
			return
		}
	}
}

func (c *Client) flushBatch(batch []*Message) {
	for _, msg := range batch {
		if err := c.writeMessage(msg); err != nil {
			atomic.AddUint64(&c.stats.Errors, 1)
		} else {
			atomic.AddUint64(&c.stats.MessagesSent, 1)
			atomic.AddUint64(&c.stats.BytesSent, uint64(HeaderSize+len(msg.Payload)))
		}
	}
}

func (c *Client) readLoop() {
	for c.connected.Load() {
		msg, err := c.readMessage()
		if err != nil {
			if !c.connected.Load() {
				return
			}
			atomic.AddUint64(&c.stats.Errors, 1)
			time.Sleep(100 * time.Millisecond)
			continue
		}

		atomic.AddUint64(&c.stats.MessagesReceived, 1)
		atomic.AddUint64(&c.stats.BytesReceived, uint64(HeaderSize+len(msg.Payload)))
		c.stats.LastMessage = time.Now()

		if c.onMessage != nil {
			c.onMessage(msg)
		}
	}
}

func (c *Client) heartbeatLoop() {
	ticker := time.NewTicker(c.config.HeartbeatInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ticker.C:
			if !c.connected.Load() {
				return
			}

			payload, _ := json.Marshal(map[string]interface{}{
				"timestamp": time.Now().Unix(),
				"stats":     c.GetStats(),
			})

			msg := &Message{
				Type:    MsgTypeHeartbeat,
				Payload: payload,
			}
			c.Send(msg)

			// Check for timeout
			if !c.stats.LastMessage.IsZero() &&
				time.Since(c.stats.LastMessage) > c.config.HeartbeatTimeout {
				c.Disconnect()
				return
			}

		case <-c.closeCh:
			return
		}
	}
}

func (c *Client) writeMessage(msg *Message) error {
	c.mu.Lock()
	defer c.mu.Unlock()

	if c.conn == nil {
		return fmt.Errorf("not connected")
	}

	payload := msg.Payload

	// Encrypt if enabled
	flags := uint8(0)
	if c.config.EnableEncryption && c.aesGCM != nil {
		nonce := make([]byte, c.aesGCM.NonceSize())
		if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
			return err
		}
		payload = c.aesGCM.Seal(nonce, nonce, payload, nil)
		flags |= FlagEncrypted
	}

	// Build header
	header := Header{
		Magic:      MagicNumber,
		Version:    ProtocolVer,
		Type:       msg.Type,
		Flags:      flags,
		SeqNum:     msg.Sequence,
		SessionID:  c.sessionID,
		PayloadLen: uint32(len(payload)),
	}
	header.Checksum = computeHeaderChecksum(&header)

	// Write header
	var buf bytes.Buffer
	binary.Write(&buf, binary.BigEndian, &header)
	binary.Write(&buf, binary.BigEndian, payload)

	// Write with timeout
	c.conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	_, err := c.conn.Write(buf.Bytes())
	return err
}

func (c *Client) readMessage() (*Message, error) {
	if c.conn == nil {
		return nil, fmt.Errorf("not connected")
	}

	// Read header
	headerBuf := make([]byte, HeaderSize)
	c.conn.SetReadDeadline(time.Now().Add(c.config.HeartbeatTimeout))
	if _, err := io.ReadFull(c.conn, headerBuf); err != nil {
		return nil, err
	}

	var header Header
	reader := bytes.NewReader(headerBuf)
	if err := binary.Read(reader, binary.BigEndian, &header); err != nil {
		return nil, err
	}

	// Validate magic
	if header.Magic != MagicNumber {
		return nil, fmt.Errorf("invalid magic number: 0x%08X", header.Magic)
	}

	// Validate checksum
	expectedChecksum := computeHeaderChecksum(&header)
	if header.Checksum != expectedChecksum {
		return nil, fmt.Errorf("header checksum mismatch")
	}

	// Read payload
	payload := make([]byte, header.PayloadLen)
	if header.PayloadLen > 0 {
		if _, err := io.ReadFull(c.conn, payload); err != nil {
			return nil, err
		}
	}

	// Decrypt if needed
	if header.Flags&FlagEncrypted != 0 && c.aesGCM != nil {
		nonceSize := c.aesGCM.NonceSize()
		if len(payload) < nonceSize {
			return nil, fmt.Errorf("payload too short for decryption")
		}
		nonce, ciphertext := payload[:nonceSize], payload[nonceSize:]
		var err error
		payload, err = c.aesGCM.Open(nil, nonce, ciphertext, nil)
		if err != nil {
			return nil, fmt.Errorf("decryption failed: %w", err)
		}
	}

	return &Message{
		Type:      header.Type,
		Sequence:  header.SeqNum,
		SessionID: fmt.Sprintf("%d", header.SessionID),
		Payload:   payload,
		Timestamp: time.Now(),
	}, nil
}

func (c *Client) nextMsgID() uint64 {
	return atomic.AddUint64(&c.msgID, 1)
}

func (c *Client) nextSeqNum() uint64 {
	return atomic.AddUint64(&c.seqNum, 1)
}

// ---------------------------------------------------------------------------
// Helper functions
// ---------------------------------------------------------------------------

func computeHeaderChecksum(h *Header) uint32 {
	var buf bytes.Buffer
	binary.Write(&buf, binary.BigEndian, h.Magic)
	binary.Write(&buf, binary.BigEndian, h.Version)
	binary.Write(&buf, binary.BigEndian, h.Type)
	binary.Write(&buf, binary.BigEndian, h.Flags)
	binary.Write(&buf, binary.BigEndian, h.SeqNum)
	binary.Write(&buf, binary.BigEndian, h.SessionID)
	binary.Write(&buf, binary.BigEndian, h.PayloadLen)

	sum := sha256.Sum256(buf.Bytes())
	return binary.BigEndian.Uint32(sum[:4])
}

func generateSessionID() uint64 {
	b := make([]byte, 8)
	rand.Read(b)
	return binary.BigEndian.Uint64(b)
}

// HMAC computes HMAC-SHA256 of data.
func HMAC(key, data []byte) []byte {
	mac := hmac.New(sha256.New, key)
	mac.Write(data)
	return mac.Sum(nil)
}

// VerifyHMAC verifies HMAC-SHA256 of data.
func VerifyHMAC(key, data, expected []byte) bool {
	computed := HMAC(key, data)
	return hmac.Equal(computed, expected)
}

// GenerateKeyPair generates an ECDSA key pair for authentication.
func GenerateKeyPair() (*ecdsa.PrivateKey, []byte, error) {
	privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}

	pubBytes, err := x509.MarshalPKIXPublicKey(&privateKey.PublicKey)
	if err != nil {
		return nil, nil, err
	}

	pubPEM := pem.EncodeToMemory(&pem.Block{
		Type:  "PUBLIC KEY",
		Bytes: pubBytes,
	})

	return privateKey, pubPEM, nil
}
