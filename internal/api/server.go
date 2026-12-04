package api

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/durationpb"
	"google.golang.org/protobuf/types/known/timestamppb"

	pb "github.com/aghman/openaim/internal/apipb"
	"github.com/aghman/openaim/internal/daemon"
	"github.com/aghman/openaim/internal/store"
)

// defaultHistory is History's limit when the request gives none.
const defaultHistory = 100

// server implements the Daemon service over a node.
type server struct {
	pb.UnimplementedDaemonServer
	n   *daemon.Node
	d   *Daemon
	log *slog.Logger
}

func (s *server) GetStatus(ctx context.Context, _ *pb.GetStatusRequest) (*pb.Status, error) {
	st, err := s.n.Status(ctx)
	if err != nil {
		return nil, s.rpcError("GetStatus", err)
	}
	var rk string
	if k := s.n.RecoveryKey(); k != nil {
		rk = k.String()
	}
	return &pb.Status{
		RecoveryKey: rk,
		IdentityKey: st.Identity.String(),
		KeyId:       st.Identity.KeyID(),
		Version:     daemon.BuildVersion(),
		StartedAt:   timestamppb.New(st.Started),
		Uptime:      durationpb.New(s.n.Now().Sub(st.Started)),
		Buddies: &pb.BuddyCounts{
			Total:      uint32(st.TotalBuddies),
			PendingOut: uint32(st.Buddies[store.PendingOut]),
			PendingIn:  uint32(st.Buddies[store.PendingIn]),
			Accepted:   uint32(st.Buddies[store.Accepted]),
			Blocked:    uint32(st.Buddies[store.Blocked]),
		},
		Presence:       presencePB(st.Presence),
		QueuedMessages: uint32(st.QueuedMessages),
		DataDir:        s.n.Paths().Dir,
		Network:        networkPB(s.n.Network()),
		Radio:          radioPB(s.n.Radio()),
		HandleRegistry: s.n.Registry(),
		HandleWarnings: uint32(st.HandleWarnings),
		DisplayName:    st.DisplayName,
	}, nil
}

func (s *server) ListBuddies(ctx context.Context, _ *pb.ListBuddiesRequest) (*pb.ListBuddiesResponse, error) {
	list, err := s.n.BuddyList(ctx)
	if err != nil {
		return nil, s.rpcError("ListBuddies", err)
	}
	out := &pb.ListBuddiesResponse{Buddies: make([]*pb.Buddy, len(list))}
	for i, e := range list {
		out.Buddies[i] = s.buddyPB(e.Buddy, e.Check, e.Details)
	}
	return out, nil
}

func (s *server) UnblockBuddy(ctx context.Context, req *pb.UnblockBuddyRequest) (*pb.Buddy, error) {
	b, err := s.n.UnblockBuddy(ctx, req.GetBuddy())
	if err != nil {
		return nil, s.rpcError("UnblockBuddy", err)
	}
	out, err := s.buddyWithCheck(ctx, b)
	return out, s.rpcError("UnblockBuddy", err)
}

func (s *server) ResendRequest(ctx context.Context, req *pb.ResendRequestRequest) (*pb.Buddy, error) {
	a, err := s.n.ResendRequest(ctx, req.GetBuddy(), req.GetGreeting())
	if err != nil {
		return nil, s.rpcError("ResendRequest", err)
	}
	// A transport failure leaves the request queued; the outgoing request's
	// state and last_error say so.
	out, err := s.buddyWithCheck(ctx, a.Buddy)
	return out, s.rpcError("ResendRequest", err)
}

func (s *server) AddBuddy(ctx context.Context, req *pb.AddBuddyRequest) (*pb.Buddy, error) {
	a, err := s.n.AddBuddyWith(ctx, daemon.AddBuddyOptions{
		Key: req.GetIdentityKey(), Handle: req.GetHandle(), Petname: req.GetPetname(), Group: req.GetGroup(),
		Invite: req.GetInviteLink(), Greeting: req.GetGreeting(),
	})
	if err != nil {
		return nil, s.rpcError("AddBuddy", err)
	}
	det, err := s.n.Details(ctx, a.Buddy)
	if err != nil {
		return nil, s.rpcError("AddBuddy", err)
	}
	out := s.buddyPB(a.Buddy, a.Check, det)
	if a.HandleDropped != nil {
		out.HandleError = errText(a.HandleDropped)
	}
	return out, nil
}

func (s *server) CheckHandle(ctx context.Context, req *pb.CheckHandleRequest) (*pb.CheckHandleResponse, error) {
	r, err := s.n.CheckHandle(ctx, req.GetBuddy())
	if err != nil {
		return nil, s.rpcError("CheckHandle", err)
	}
	det, err := s.n.Details(ctx, r.Buddy)
	if err != nil {
		return nil, s.rpcError("CheckHandle", err)
	}
	return &pb.CheckHandleResponse{Buddy: s.buddyPB(r.Buddy, &r.Check, det), Result: handleStatuses[r.Result]}, nil
}

func (s *server) LookupBuddy(ctx context.Context, req *pb.LookupBuddyRequest) (*pb.LookupBuddyResponse, error) {
	r, err := s.n.LookupBuddy(ctx, req.GetBuddy())
	if err != nil {
		return nil, s.rpcError("LookupBuddy", err)
	}
	b, err := s.buddyWithCheck(ctx, r.Buddy)
	if err != nil {
		return nil, s.rpcError("LookupBuddy", err)
	}
	out := &pb.LookupBuddyResponse{Buddy: b, Found: r.Found, DaysTried: r.Days, Took: durationpb.New(r.Took)}
	if r.Found {
		f := r.Record
		out.PeerId, out.IssuedAt, out.ExpiresAt, out.Day, out.Seq = f.ID.String(), ts(f.IssuedAt), ts(f.ExpiresAt), f.Day, f.Seq
		for _, a := range f.Addrs {
			out.Addrs = append(out.Addrs, a.String())
		}
	}
	if r.Err != nil {
		out.Error = errText(r.Err)
	}
	for _, d := range r.DayErrs {
		out.DayErrors = append(out.DayErrors, &pb.LookupDayError{Day: d.Day, Error: errText(d.Err)})
	}
	return out, nil
}

func (s *server) SetBuddyHandle(ctx context.Context, req *pb.SetBuddyHandleRequest) (*pb.Buddy, error) {
	b, c, err := s.n.SetBuddyHandle(ctx, req.GetBuddy(), req.GetHandle())
	if err != nil {
		return nil, s.rpcError("SetBuddyHandle", err)
	}
	det, err := s.n.Details(ctx, b)
	if err != nil {
		return nil, s.rpcError("SetBuddyHandle", err)
	}
	return s.buddyPB(b, c, det), nil
}

func (s *server) CreateInvite(_ context.Context, req *pb.CreateInviteRequest) (*pb.CreateInviteResponse, error) {
	inv, err := s.n.CreateInvite(daemon.InviteOptions{Handle: req.GetHandle(), ContactHint: req.GetContactHint()})
	if err != nil {
		return nil, s.rpcError("CreateInvite", err)
	}
	return &pb.CreateInviteResponse{Link: inv.Link, IdentityKey: inv.Invite.Key.String(), Handle: inv.Invite.Handle,
		ContactHint: inv.Invite.Contact, Note: inv.Note}, nil
}

func (s *server) AcceptBuddy(ctx context.Context, req *pb.AcceptBuddyRequest) (*pb.Buddy, error) {
	b, err := s.n.AcceptBuddy(ctx, req.GetBuddy())
	if err != nil {
		return nil, s.rpcError("AcceptBuddy", err)
	}
	out, err := s.buddyWithCheck(ctx, b)
	return out, s.rpcError("AcceptBuddy", err)
}

func (s *server) DeclineBuddy(ctx context.Context, req *pb.DeclineBuddyRequest) (*pb.DeclineBuddyResponse, error) {
	if _, err := s.n.DeclineBuddy(ctx, req.GetBuddy()); err != nil {
		return nil, s.rpcError("DeclineBuddy", err)
	}
	return &pb.DeclineBuddyResponse{}, nil
}

func (s *server) BlockBuddy(ctx context.Context, req *pb.BlockBuddyRequest) (*pb.Buddy, error) {
	b, err := s.n.BlockBuddy(ctx, req.GetBuddy())
	if err != nil {
		return nil, s.rpcError("BlockBuddy", err)
	}
	out, err := s.buddyWithCheck(ctx, b)
	return out, s.rpcError("BlockBuddy", err)
}

func (s *server) SetBuddyLabels(ctx context.Context, req *pb.SetBuddyLabelsRequest) (*pb.Buddy, error) {
	b, err := s.n.SetBuddyLabels(ctx, req.GetBuddy(), req.Petname, req.Group)
	if err != nil {
		return nil, s.rpcError("SetBuddyLabels", err)
	}
	out, err := s.buddyWithCheck(ctx, b)
	return out, s.rpcError("SetBuddyLabels", err)
}

func (s *server) RemoveBuddy(ctx context.Context, req *pb.RemoveBuddyRequest) (*pb.RemoveBuddyResponse, error) {
	b, err := s.n.RemoveBuddy(ctx, req.GetBuddy())
	if err != nil {
		return nil, s.rpcError("RemoveBuddy", err)
	}
	// Its handle check state and details went with it.
	return &pb.RemoveBuddyResponse{Buddy: s.buddyPB(b, nil, nil)}, nil
}

func (s *server) SetBuddyVerified(ctx context.Context, req *pb.SetBuddyVerifiedRequest) (*pb.Buddy, error) {
	b, err := s.n.SetBuddyVerified(ctx, req.GetBuddy(), req.GetVerified())
	if err != nil {
		return nil, s.rpcError("SetBuddyVerified", err)
	}
	out, err := s.buddyWithCheck(ctx, b)
	return out, s.rpcError("SetBuddyVerified", err)
}

func (s *server) GetSafetyNumber(ctx context.Context, req *pb.GetSafetyNumberRequest) (*pb.SafetyNumber, error) {
	sn, b, err := s.n.SafetyNumber(ctx, req.GetBuddy())
	if err != nil {
		return nil, s.rpcError("GetSafetyNumber", err)
	}
	out, err := s.buddyWithCheck(ctx, b)
	if err != nil {
		return nil, s.rpcError("GetSafetyNumber", err)
	}
	return &pb.SafetyNumber{SafetyNumber: sn, Buddy: out}, nil
}

func (s *server) SendIM(ctx context.Context, req *pb.SendIMRequest) (*pb.SendIMResponse, error) {
	m, err := s.n.SendIM(ctx, req.GetBuddy(), req.GetText())
	if err != nil {
		return nil, s.rpcError("SendIM", err)
	}
	return &pb.SendIMResponse{MsgId: m.MsgID.String(), Message: messagePB(m)}, nil
}

func (s *server) History(ctx context.Context, req *pb.HistoryRequest) (*pb.HistoryResponse, error) {
	limit := int(req.GetLimit())
	if limit == 0 {
		limit = defaultHistory
	}
	ms, err := s.n.History(ctx, req.GetBuddy(), limit)
	if err != nil {
		return nil, s.rpcError("History", err)
	}
	out := &pb.HistoryResponse{Messages: make([]*pb.Message, len(ms))}
	for i, m := range ms {
		out.Messages[i] = messagePB(m)
	}
	return out, nil
}

func (s *server) SetPresence(ctx context.Context, req *pb.SetPresenceRequest) (*pb.Presence, error) {
	st, ok := presenceFromPB[req.GetState()]
	if !ok {
		return nil, apiError(codes.InvalidArgument, ReasonInvalidArgument, fmt.Sprintf("presence state %v", req.GetState()))
	}
	p, err := s.n.SetPresenceWith(ctx, daemon.PresenceOptions{State: st, Away: req.GetAwayMessage(),
		UseSavedAway: req.GetUseSavedAwayMessage()})
	if err != nil {
		return nil, s.rpcError("SetPresence", err)
	}
	return presencePB(p), nil
}

func (s *server) Activity(_ context.Context, req *pb.ActivityRequest) (*pb.ActivityResponse, error) {
	at := s.n.Now()
	if req.GetAt() != nil {
		if err := req.GetAt().CheckValid(); err != nil {
			return nil, apiError(codes.InvalidArgument, ReasonInvalidArgument, fmt.Sprintf("at: %v", err))
		}
		at = req.GetAt().AsTime()
	}
	if err := s.n.Activity(at); err != nil {
		return nil, s.rpcError("Activity", err)
	}
	return &pb.ActivityResponse{}, nil
}

func (s *server) SubscribeEvents(_ *pb.SubscribeEventsRequest, stream grpc.ServerStreamingServer[pb.Event]) error {
	sub := s.n.Subscribe()
	defer sub.Close()
	ready := &pb.Event{Seq: sub.Seq, Time: timestamppb.New(s.n.Now()), Kind: &pb.Event_Ready{Ready: &pb.Ready{}}}
	if err := stream.Send(ready); err != nil {
		return err
	}
	for {
		select {
		case e, ok := <-sub.C:
			if !ok {
				switch err := sub.Err(); {
				case errors.Is(err, daemon.ErrLagged):
					return errLagged
				case errors.Is(err, daemon.ErrClosed):
					return errShuttingDown
				default:
					return nil
				}
			}
			if pe := s.eventPB(e); pe != nil {
				if err := stream.Send(pe); err != nil {
					return err
				}
			}
		case <-s.d.stopping:
			return errShuttingDown
		case <-stream.Context().Done():
			return status.FromContextError(stream.Context().Err()).Err()
		}
	}
}

func (s *server) ExportBackup(ctx context.Context, req *pb.ExportBackupRequest) (*pb.ExportBackupResponse, error) {
	b, err := s.n.ExportBackupWith(ctx, daemon.ExportBackupOptions{
		Passphrase: req.GetPassphrase(), Previous: req.GetPreviousBackup(), PreviousPassphrase: req.GetPreviousPassphrase(),
	})
	if err != nil {
		return nil, s.rpcError("ExportBackup", err)
	}
	out := &pb.ExportBackupResponse{Backup: b.Blob, IncludesRecoveryKey: b.IncludesRecovery}
	if b.RecoveryKey != nil {
		out.RecoveryKey = b.RecoveryKey.String()
	}
	if req.GetIncludeRecoveryPhrase() {
		out.RecoveryPhrase = s.n.RecoveryPhrase()
	}
	s.log.Info("backup exported", "bytes", len(b.Blob), "with_phrase", req.GetIncludeRecoveryPhrase(),
		"with_recovery_key", b.IncludesRecovery)
	return out, nil
}

func (s *server) Shutdown(context.Context, *pb.ShutdownRequest) (*pb.ShutdownResponse, error) {
	s.log.Info("shutdown requested over the API")
	s.d.requestStop()
	return &pb.ShutdownResponse{}, nil
}

// logUnary logs each call at debug level, and failures at warn.
func logUnary(log *slog.Logger) grpc.UnaryServerInterceptor {
	return func(ctx context.Context, req any, info *grpc.UnaryServerInfo, h grpc.UnaryHandler) (any, error) {
		start := time.Now()
		resp, err := h(ctx, req)
		code := status.Code(err)
		lvl := slog.LevelDebug
		if code != codes.OK && code != codes.InvalidArgument && code != codes.NotFound && code != codes.AlreadyExists {
			lvl = slog.LevelWarn
		}
		log.Log(ctx, lvl, "rpc", "method", info.FullMethod, "code", code.String(), "took", time.Since(start))
		return resp, err
	}
}
