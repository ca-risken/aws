package remediationproposal

import (
	"context"
	"errors"
	"testing"
	"testing/synctest"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	awssqs "github.com/aws/aws-sdk-go-v2/service/sqs"
	"github.com/aws/aws-sdk-go-v2/service/sqs/types"
	"github.com/ca-risken/common/pkg/logging"
	commonsqs "github.com/ca-risken/common/pkg/sqs"
	"github.com/ca-risken/core/proto/ai"
	coreaimocks "github.com/ca-risken/core/proto/ai/mocks"
	"github.com/stretchr/testify/mock"
)

type processorFunc func(context.Context, *QueueMessage, string) error

func (f processorFunc) Process(ctx context.Context, msg *QueueMessage, requestID string) error {
	return f(ctx, msg, requestID)
}

func TestHandleMessage(t *testing.T) {
	const body = `{"remediation_proposal_id":1001,"finding_id":2001,"project_id":1001,"assume_role_arn":"arn:aws:iam::123456789012:role/test","external_id":"external"}`
	errProcess := errors.New("process error")
	errPermanent := commonsqs.WrapNonRetryable(errProcess)
	errUpdate := errors.New("update error")
	cases := []struct {
		name        string
		body        string
		attemptErrs []error
		updateErr   error
		timeout     bool
		cancel      bool
		wantStatus  string
		wantElapsed time.Duration
		wantErr     error
	}{
		{name: "success", body: body, attemptErrs: []error{nil}, wantStatus: remediationProposalStatusSucceeded},
		{name: "invalid message", body: `{"remediation_proposal_id":1001}`},
		{
			name: "retry then succeed", body: body, attemptErrs: []error{errProcess, nil},
			wantStatus: remediationProposalStatusSucceeded, wantElapsed: time.Second,
		},
		{
			name: "retry attempts exhausted", body: body, attemptErrs: []error{errProcess, errProcess, errProcess},
			wantStatus: remediationProposalStatusFailed, wantElapsed: 3 * time.Second,
		},
		{
			name: "permanent failure", body: body, attemptErrs: []error{errPermanent},
			wantStatus: remediationProposalStatusFailed,
		},
		{
			name: "processing budget exhausted", body: body, attemptErrs: []error{context.DeadlineExceeded},
			timeout: true, wantStatus: remediationProposalStatusFailed, wantElapsed: 150 * time.Second,
		},
		{
			name: "worker cancellation keeps message", body: body, attemptErrs: []error{errProcess},
			cancel: true, wantErr: context.Canceled,
		},
		{
			name: "status update failure keeps message", body: body, attemptErrs: []error{errPermanent},
			wantStatus: remediationProposalStatusFailed, updateErr: errUpdate, wantErr: errUpdate,
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()
				attempts := 0
				processor := processorFunc(func(ctx context.Context, msg *QueueMessage, _ string) error {
					if msg.RemediationProposalID != 1001 {
						t.Fatalf("unexpected proposal ID: %d", msg.RemediationProposalID)
					}
					if attempts >= len(c.attemptErrs) {
						t.Fatal("unexpected processor attempt")
					}
					err := c.attemptErrs[attempts]
					attempts++
					if c.timeout {
						<-ctx.Done()
						return ctx.Err()
					}
					if c.cancel {
						cancel()
					}
					return err
				})
				aiClient := coreaimocks.NewAIServiceClient(t)
				if c.wantStatus != "" {
					aiClient.On("UpdateRemediationProposalStatus", mock.MatchedBy(func(ctx context.Context) bool {
						return ctx.Err() == nil
					}), mock.MatchedBy(func(req *ai.UpdateRemediationProposalStatusRequest) bool {
						detail := ""
						if c.wantStatus == remediationProposalStatusFailed {
							detail = "failed to generate remediation proposal"
						}
						return attempts == len(c.attemptErrs) && req.ProjectId == 1001 &&
							req.RemediationProposalId == 1001 && req.Status == c.wantStatus && req.StatusDetail == detail
					})).Return(&ai.UpdateRemediationProposalStatusResponse{}, c.updateErr).Once()
				}
				queue := &mockQueueClient{receiveResp: &awssqs.ReceiveMessageOutput{
					Messages: []types.Message{{Body: aws.String(c.body), ReceiptHandle: aws.String("receipt")}},
				}}
				logger := logging.NewLogger()
				handler := NewSqsHandler(logger, processor, aiClient)
				runner := NewRunner(queue, "https://example.com/queue", 20, commonsqs.RetryableErrorHandler(handler), logger)
				started := time.Now()
				processed, err := runner.RunOnce(ctx)
				if !processed || !errors.Is(err, c.wantErr) {
					t.Fatalf("RunOnce() = (%t, %v), want (true, %v)", processed, err, c.wantErr)
				}
				if queue.deleted != (c.wantErr == nil) {
					t.Fatalf("message deleted = %t, want %t", queue.deleted, c.wantErr == nil)
				}
				if attempts != len(c.attemptErrs) {
					t.Fatalf("attempts = %d, want %d", attempts, len(c.attemptErrs))
				}
				if elapsed := time.Since(started); elapsed != c.wantElapsed {
					t.Fatalf("elapsed = %s, want %s", elapsed, c.wantElapsed)
				}
			})
		})
	}
}

func TestRemediationProposalStatusDetail(t *testing.T) {
	cases := []struct {
		name string
		err  error
		want string
	}{
		{name: "finding", err: errors.New("failed to get finding: account_id=123"), want: "failed to get finding"},
		{name: "assume role", err: errors.New("failed to assume role: arn=secret"), want: "failed to assume role"},
		{name: "mcp proxy", err: errors.New("failed to start AWS MCP proxy: command=secret"), want: "failed to start MCP proxy"},
		{name: "provider", err: errors.New("unsupported finding provider: provider=secret"), want: "unsupported finding provider"},
		{name: "provider target", err: errors.New("invalid finding provider target: account_id=123"), want: "invalid finding provider target"},
		{name: "unknown", err: errors.New("internal error: secret"), want: "failed to generate remediation proposal"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := remediationProposalStatusDetail(c.err); got != c.want {
				t.Fatalf("unexpected status detail: got=%q, want=%q", got, c.want)
			}
		})
	}
}

func TestHandleMessageWithoutProcessor(t *testing.T) {
	handler := NewSqsHandler(logging.NewLogger(), nil, coreaimocks.NewAIServiceClient(t))
	err := handler.HandleMessage(context.Background(), &types.Message{})
	if err == nil {
		t.Fatal("expected error but got nil")
	}
	if err.Error() != "remediation proposal processor is required" {
		t.Fatalf("unexpected error: %v", err)
	}
}
