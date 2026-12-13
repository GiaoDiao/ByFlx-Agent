package wsclient

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"fluxnet/pkg/protocol"
)

func TestPendingReceiptRetriesUntilConfirmed(t *testing.T) {
	c := NewClient(Config{DataDir: t.TempDir()}, nil, nil, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	send := make(chan []byte, 1)
	go c.retryPendingReceipts(ctx, send)
	receipt := protocol.ReceiptSubmitPayload{TaskID: "task-1", SigA: "original"}
	c.enqueuePendingReceipt(receipt)
	read := func() {
		t.Helper()
		select {
		case msg := <-send:
			var env protocol.Envelope
			var got protocol.ReceiptSubmitPayload
			if json.Unmarshal(msg, &env) != nil || env.Type != "receipt_submit" || json.Unmarshal(env.Payload, &got) != nil || got.TaskID != receipt.TaskID || got.SigA != receipt.SigA {
				t.Fatalf("unexpected receipt %s", msg)
			}
		case <-ctx.Done():
			t.Fatal("expected receipt submission")
		}
	}
	read()
	c.handleReceiptAck(protocol.ReceiptAckPayload{TaskID: receipt.TaskID, Retryable: true})
	if _, ok := NewClient(Config{DataDir: c.cfg.DataDir}, nil, nil, nil).pendingReceipts[receipt.TaskID]; !ok {
		t.Fatal("temporary failure removed persisted receipt")
	}
	read()
	c.handleReceiptAck(protocol.ReceiptAckPayload{TaskID: receipt.TaskID, OK: true})
	if len(NewClient(Config{DataDir: c.cfg.DataDir}, nil, nil, nil).pendingReceipts) != 0 {
		t.Fatal("successful ack left receipt on disk")
	}
}
