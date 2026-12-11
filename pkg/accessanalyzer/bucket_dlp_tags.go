package accessanalyzer

import (
	"context"
	"maps"
	"slices"

	"github.com/ca-risken/aws/pkg/common"
	"github.com/ca-risken/core/proto/finding"
	"github.com/ca-risken/datasource-api/pkg/message"
)

const (
	tagSensitiveData = "sensitive-data"
	dlpTagPageSize   = 200
)

var dlpContentTags = map[string]string{
	"PII":          "pii",
	"CREDENTIAL":   "credential",
	"PAYMENT_CARD": "payment-card",
	"CLIENT_DATA":  "client-data",
	"OTHER":        "sensitive-other",
}

func (r *bucketDLPScan) findingTags() []string {
	if r == nil {
		return nil
	}
	tags := make(map[string]struct{})
	for _, file := range r.SensitiveObjects {
		if file.TestData == nil || *file.TestData {
			continue
		}
		tags[tagSensitiveData] = struct{}{}
		for _, contentType := range file.ContentType {
			if tag := dlpContentTags[contentType]; tag != "" {
				tags[tag] = struct{}{}
			}
		}
	}
	if len(tags) == 0 {
		return nil
	}
	return slices.Sorted(maps.Keys(tags))
}

// Remove only scanner-managed tags, using exact resource names and tag IDs.
func (s *SqsHandler) removeStaleDLPFindingTags(ctx context.Context, projectID uint32, updates []*finding.FindingBatchForUpsert) error {
	if len(updates) == 0 {
		return nil
	}
	managedTags := append([]string{common.TagPublicFacing, tagSensitiveData}, slices.Sorted(maps.Values(dlpContentTags))...)
	targets := make(map[string]*finding.FindingBatchForUpsert, len(updates))
	resourceTags := make(map[string][]string)
	for _, update := range updates {
		targets[update.Finding.DataSourceId] = update
		name := update.Finding.ResourceName
		resourceTags[name] = append(resourceTags[name], tagNames(update.Tag)...)
	}
	stored, err := s.findingClient.BatchListFinding(ctx, &finding.BatchListFindingRequest{
		ProjectId: projectID, DataSource: []string{message.AWSAccessAnalyzerDataSource},
		ResourceName: slices.Sorted(maps.Keys(resourceTags)), Tag: managedTags,
	})
	if err != nil {
		return err
	}
	var staleTags []*finding.FindingTag
	staleResources := make(map[string]struct{})
	slices.Sort(stored.FindingId)
	for _, id := range slices.Compact(stored.FindingId) {
		detail, err := s.findingClient.GetFinding(ctx, &finding.GetFindingRequest{ProjectId: projectID, FindingId: id})
		if err != nil {
			return err
		}
		current := detail.GetFinding()
		update, ok := targets[current.GetDataSourceId()]
		if !ok || current.GetResourceName() != update.Finding.ResourceName {
			continue
		}
		tags, err := s.listFindingTags(ctx, projectID, id)
		if err != nil {
			return err
		}
		desired := tagNames(update.Tag)
		for _, tag := range tags {
			if slices.Contains(managedTags, tag.Tag) && !slices.Contains(desired, tag.Tag) {
				staleTags = append(staleTags, tag)
				if !slices.Contains(resourceTags[current.ResourceName], tag.Tag) {
					staleResources[current.ResourceName] = struct{}{}
				}
			}
		}
	}
	// Clear resource tags first so a failed request can be retried via the finding tags.
	for name := range staleResources {
		resource, err := s.findingClient.PutResource(ctx, &finding.PutResourceRequest{
			ProjectId: projectID, Resource: &finding.ResourceForUpsert{ProjectId: projectID, ResourceName: name},
		})
		if err != nil {
			return err
		}
		tags, err := s.listResourceTags(ctx, projectID, resource.Resource.ResourceId)
		if err != nil {
			return err
		}
		for _, tag := range tags {
			if slices.Contains(managedTags, tag.Tag) && !slices.Contains(resourceTags[name], tag.Tag) {
				if _, err := s.findingClient.UntagResource(ctx, &finding.UntagResourceRequest{ProjectId: projectID, ResourceTagId: tag.ResourceTagId}); err != nil {
					return err
				}
			}
		}
	}
	for _, tag := range staleTags {
		if _, err := s.findingClient.UntagFinding(ctx, &finding.UntagFindingRequest{ProjectId: projectID, FindingTagId: tag.FindingTagId}); err != nil {
			return err
		}
	}
	return nil
}

func (s *SqsHandler) listFindingTags(ctx context.Context, projectID uint32, findingID uint64) ([]*finding.FindingTag, error) {
	var tags []*finding.FindingTag
	for offset := int32(0); ; offset += dlpTagPageSize {
		page, err := s.findingClient.ListFindingTag(ctx, &finding.ListFindingTagRequest{
			ProjectId: projectID, FindingId: findingID, Offset: offset, Limit: dlpTagPageSize,
		})
		if err != nil {
			return nil, err
		}
		tags = append(tags, page.Tag...)
		if len(page.Tag) < dlpTagPageSize {
			return tags, nil
		}
	}
}

func (s *SqsHandler) listResourceTags(ctx context.Context, projectID uint32, resourceID uint64) ([]*finding.ResourceTag, error) {
	var tags []*finding.ResourceTag
	for offset := int32(0); ; offset += dlpTagPageSize {
		page, err := s.findingClient.ListResourceTag(ctx, &finding.ListResourceTagRequest{
			ProjectId: projectID, ResourceId: resourceID, Offset: offset, Limit: dlpTagPageSize,
		})
		if err != nil {
			return nil, err
		}
		tags = append(tags, page.Tag...)
		if len(page.Tag) < dlpTagPageSize {
			return tags, nil
		}
	}
}

func tagNames(tags []*finding.FindingTagForBatch) []string {
	names := make([]string, 0, len(tags))
	for _, tag := range tags {
		names = append(names, tag.Tag)
	}
	return names
}
