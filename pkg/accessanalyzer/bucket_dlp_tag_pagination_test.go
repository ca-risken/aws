package accessanalyzer

import (
	"context"
	"fmt"
	"slices"
	"testing"

	"github.com/ca-risken/core/proto/finding"
	"github.com/ca-risken/core/proto/finding/mocks"
	"github.com/google/go-cmp/cmp"
	"github.com/stretchr/testify/mock"
	"google.golang.org/grpc"
	empty "google.golang.org/protobuf/types/known/emptypb"
)

func TestDLPTagPagination(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name  string
		input int
		want  []int32
	}{
		{name: "empty", want: []int32{0}},
		{name: "one tag", input: 1, want: []int32{0}},
		{name: "below limit", input: 199, want: []int32{0}},
		{name: "at limit", input: 200, want: []int32{0, 200}},
		{name: "above limit", input: 201, want: []int32{0, 200}},
		{name: "two full pages", input: 400, want: []int32{0, 200, 400}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			client := mocks.NewFindingServiceClient(t)
			client.On("BatchListFinding", mock.Anything, mock.Anything).Return(&finding.BatchListFindingResponse{FindingId: []uint64{1}}, nil).Once()
			client.On("GetFinding", mock.Anything, mock.Anything).Return(&finding.GetFindingResponse{Finding: &finding.Finding{DataSourceId: "current", ResourceName: "bucket"}}, nil).Once()
			var findingTags []*finding.FindingTag
			var resourceTags []*finding.ResourceTag
			var wantFinding, wantResource []uint64
			for i := range tt.input {
				tag := fmt.Sprintf("manual-%03d", i)
				switch i {
				case 0:
					tag = "pii"
				case tt.input - 1:
					tag = "credential"
				}
				id := uint64(i + 1)
				findingTags = append(findingTags, &finding.FindingTag{FindingTagId: id, Tag: tag})
				resourceTags = append(resourceTags, &finding.ResourceTag{ResourceTagId: id + 1000, Tag: tag})
				if tag == "pii" || tag == "credential" {
					wantFinding = append(wantFinding, id)
					wantResource = append(wantResource, id+1000)
				}
			}
			var findingOffsets, resourceOffsets []int32
			client.On("ListFindingTag", mock.Anything, mock.Anything).Return(func(_ context.Context, req *finding.ListFindingTagRequest, _ ...grpc.CallOption) (*finding.ListFindingTagResponse, error) {
				if err := req.Validate(); err != nil {
					return nil, err
				}
				findingOffsets = append(findingOffsets, req.Offset)
				end := min(int(req.Offset+req.Limit), len(findingTags))
				return &finding.ListFindingTagResponse{Tag: findingTags[int(req.Offset):end]}, nil
			}).Times(len(tt.want))
			var gotFinding, gotResource []uint64
			if tt.input > 0 {
				client.On("PutResource", mock.Anything, mock.Anything).Return(&finding.PutResourceResponse{Resource: &finding.Resource{ResourceId: 10}}, nil).Once()
				client.On("ListResourceTag", mock.Anything, mock.Anything).Return(func(_ context.Context, req *finding.ListResourceTagRequest, _ ...grpc.CallOption) (*finding.ListResourceTagResponse, error) {
					if err := req.Validate(); err != nil {
						return nil, err
					}
					resourceOffsets = append(resourceOffsets, req.Offset)
					end := min(int(req.Offset+req.Limit), len(resourceTags))
					return &finding.ListResourceTagResponse{Tag: resourceTags[int(req.Offset):end]}, nil
				}).Times(len(tt.want))
				client.On("UntagResource", mock.Anything, mock.Anything).Run(func(args mock.Arguments) {
					id := args.Get(1).(*finding.UntagResourceRequest).ResourceTagId
					gotResource = append(gotResource, id)
					index := slices.IndexFunc(resourceTags, func(tag *finding.ResourceTag) bool { return tag.ResourceTagId == id })
					resourceTags = slices.Delete(resourceTags, index, index+1)
				}).Return(&empty.Empty{}, nil).Times(len(wantResource))
				client.On("UntagFinding", mock.Anything, mock.Anything).Run(func(args mock.Arguments) {
					id := args.Get(1).(*finding.UntagFindingRequest).FindingTagId
					gotFinding = append(gotFinding, id)
				}).Return(&empty.Empty{}, nil).Times(len(wantFinding))
			}
			handler := &SqsHandler{findingClient: client}
			input := []*finding.FindingBatchForUpsert{{Finding: &finding.FindingForUpsert{DataSourceId: "current", ResourceName: "bucket"}}}
			if err := handler.removeStaleDLPFindingTags(t.Context(), 1, input); err != nil {
				t.Fatal(err)
			}
			if diff := cmp.Diff(tt.want, findingOffsets); diff != "" {
				t.Errorf("finding page offsets mismatch (-want +got):\n%s", diff)
			}
			if tt.input > 0 {
				if diff := cmp.Diff(tt.want, resourceOffsets); diff != "" {
					t.Errorf("resource page offsets mismatch (-want +got):\n%s", diff)
				}
			}
			if diff := cmp.Diff(wantFinding, gotFinding); diff != "" {
				t.Errorf("removed finding tags mismatch (-want +got):\n%s", diff)
			}
			if diff := cmp.Diff(wantResource, gotResource); diff != "" {
				t.Errorf("removed resource tags mismatch (-want +got):\n%s", diff)
			}
		})
	}
}
