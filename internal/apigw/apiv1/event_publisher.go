package apiv1

import (
	"context"

	"github.com/sirosfoundation/siros-vc/internal/vcclient"
)

type EventPublisher interface {
	Upload(uploadRequest *vcclient.UploadRequest) error
	Close(ctx context.Context) error
}
