package remediationproposal

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/sqs/types"
	"github.com/ca-risken/common/pkg/logging"
	mimosasqs "github.com/ca-risken/common/pkg/sqs"
	"github.com/ca-risken/core/proto/ai"
	"google.golang.org/grpc"
)

const (
	remediationProposalStatusFailed    = "FAILED"
	remediationProposalStatusSucceeded = "SUCCEEDED"
	proposalProcessingTimeout          = 150 * time.Second
	proposalStatusUpdateTimeout        = 10 * time.Second
	proposalMaxAttempts                = 3
	proposalRetryDelay                 = time.Second
)

type remediationProposalUpdater interface {
	UpdateRemediationProposalStatus(ctx context.Context, in *ai.UpdateRemediationProposalStatusRequest, opts ...grpc.CallOption) (*ai.UpdateRemediationProposalStatusResponse, error)
}

type SqsHandler struct {
	logger    logging.Logger
	processor Processor
	ai        remediationProposalUpdater
}

type Processor interface {
	Process(ctx context.Context, msg *QueueMessage, requestID string) error
}

func NewSqsHandler(l logging.Logger, processor Processor, ai remediationProposalUpdater) *SqsHandler {
	return &SqsHandler{
		logger:    l,
		processor: processor,
		ai:        ai,
	}
}

func (s *SqsHandler) HandleMessage(ctx context.Context, sqsMsg *types.Message) error {
	if s.processor == nil {
		return errors.New("remediation proposal processor is required")
	}

	msgBody := aws.ToString(sqsMsg.Body)
	s.logger.Info(ctx, "got remediation proposal message")

	msg, err := ParseQueueMessage(msgBody)
	if err != nil {
		s.logger.Errorf(ctx, "Invalid remediation proposal message: message_id=%s, err=%+v", aws.ToString(sqsMsg.MessageId), err)
		return mimosasqs.WrapNonRetryable(err)
	}
	s.logger.Debugf(ctx,
		"remediation proposal message: remediation_proposal_id=%d, finding_id=%d, project_id=%d",
		msg.RemediationProposalID,
		msg.FindingID,
		msg.ProjectID,
	)

	requestID, err := s.logger.GenerateRequestID(fmt.Sprint(msg.ProjectID))
	if err != nil {
		s.logger.Warnf(ctx, "Failed to generate requestID: err=%+v", err)
		requestID = fmt.Sprint(msg.ProjectID)
	}

	s.logger.Infof(ctx, "start remediation proposal, RequestID=%s", requestID)
	err = s.processWithRetry(ctx, msg, requestID)
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if err != nil {
		if statusErr := s.updateRemediationProposalStatus(ctx, msg, remediationProposalStatusFailed, remediationProposalStatusDetail(err)); statusErr != nil {
			return fmt.Errorf("failed to update remediation proposal status: process_err=%v: %w", err, statusErr)
		}
		return mimosasqs.WrapNonRetryable(err)
	}
	if err := s.updateRemediationProposalStatus(ctx, msg, remediationProposalStatusSucceeded, ""); err != nil {
		return err
	}
	s.logger.Infof(ctx, "end remediation proposal, RequestID=%s", requestID)
	return nil
}

func (s *SqsHandler) processWithRetry(ctx context.Context, msg *QueueMessage, requestID string) error {
	ctx, cancel := context.WithTimeout(ctx, proposalProcessingTimeout)
	defer cancel()

	for attempt := 1; ; attempt++ {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		err := s.processor.Process(ctx, msg, requestID)
		var nonRetryable mimosasqs.NonRetryableError
		if err == nil || errors.As(err, &nonRetryable) || attempt == proposalMaxAttempts {
			return err
		}

		s.logger.Warnf(ctx, "Retrying remediation proposal: remediation_proposal_id=%d, attempt=%d", msg.RemediationProposalID, attempt+1)
		timer := time.NewTimer(time.Duration(attempt) * proposalRetryDelay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
	}
}

func remediationProposalStatusDetail(err error) string {
	message := err.Error()
	switch {
	case strings.Contains(message, "failed to get finding"):
		return "failed to get finding"
	case strings.Contains(message, "failed to assume role"):
		return "failed to assume role"
	case strings.Contains(message, "failed to start AWS MCP proxy"):
		return "failed to start MCP proxy"
	case strings.Contains(message, "unsupported finding provider"):
		return "unsupported finding provider"
	case strings.Contains(message, "invalid finding provider target"):
		return "invalid finding provider target"
	default:
		return "failed to generate remediation proposal"
	}
}

func (s *SqsHandler) updateRemediationProposalStatus(ctx context.Context, msg *QueueMessage, status, statusDetail string) error {
	if s.ai == nil {
		return errors.New("remediation proposal AI client is required")
	}
	ctx, cancel := context.WithTimeout(ctx, proposalStatusUpdateTimeout)
	defer cancel()
	if _, err := s.ai.UpdateRemediationProposalStatus(ctx, &ai.UpdateRemediationProposalStatusRequest{
		ProjectId:             msg.ProjectID,
		RemediationProposalId: msg.RemediationProposalID,
		Status:                status,
		StatusDetail:          statusDetail,
	}); err != nil {
		return fmt.Errorf("failed to update remediation proposal status: remediation_proposal_id=%d, status=%s, err=%w", msg.RemediationProposalID, status, err)
	}
	return nil
}
