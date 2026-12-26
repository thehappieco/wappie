package store

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"whatserver2/internal/pg"
)

var (
	ErrMembershipForbidden = errors.New("store: membership action is not authorized")
	ErrLastOwner           = errors.New("store: workspace needs an active owner")
	ErrInvalidMembership   = errors.New("store: invalid membership role or status")
	// ErrWorkspaceBusy is an owner's strand override that waited too long
	// for the workspace (holdOwnersMailedTx); nothing changed, and it can
	// be tried again.
	ErrWorkspaceBusy = errors.New("store: the workspace is busy; try again in a few seconds")
)

type MemberDeviceAccess struct {
	DeviceID uuid.UUID `json:"device_id"`
	Label    string    `json:"label"`
	PN       string    `json:"pn"`
	HasKey   bool      `json:"has_key"`
	Read     bool      `json:"read"`
	Send     bool      `json:"send"`
	Manage   bool      `json:"manage"`
}
type Member struct {
	ID           uuid.UUID            `json:"id"`
	Email        string               `json:"email"`
	Name         string               `json:"name"`
	Avatar       string               `json:"avatar"`
	DeviceAccess []MemberDeviceAccess `json:"device_access"`
	Role         string               `json:"role"`
	Status       string               `json:"status"`
	LastOwner    bool                 `json:"last_owner"`
	CreatedAt    time.Time            `json:"created_at"`
	// LastKeyHolderOfDeleted, for an owner who reads the list, is every
	// deleted number not yet purged whose last recoverable key this member
	// holds, when every number they would strand is deleted: removing or
	// disabling them is last_reader_of_deleted, which only the strand
	// override goes past. A member who would strand a live number is never
	// listed (last_device_reader, whatever the flag).
	LastKeyHolderOfDeleted []DeletedNumberRef `json:"last_key_holder_of_deleted,omitempty"`
	// LastKeyHolderOfDeletedAny is the same, for an admin who reads the
	// list, without a label or a date.
	LastKeyHolderOfDeletedAny bool `json:"last_key_holder_of_deleted_any,omitempty"`
	// StrandOverride, for an owner who reads the list, is the override's
	// gate (ownersMailedTx): the platform will mail the other owners, so
	// strand_deleted would go on. False for anyone else, and where the
	// platform manages the members (managedTx).
	StrandOverride bool `json:"strand_override,omitempty"`
}

// lockWorkspaceManager serializes permission changes and last-owner checks on
// one workspace. Never trust a role supplied by the request or an old session.
func lockWorkspaceManager(ctx context.Context, tx pgx.Tx, tenant, actor uuid.UUID) (string, error) {
	if tenant == uuid.Nil {
		return "", ErrMembershipForbidden
	}
	var status string
	if err := tx.QueryRow(ctx, `SELECT status FROM tenants WHERE id = $1 FOR UPDATE`, tenant).Scan(&status); err != nil {
		return "", err
	}
	if status != "active" {
		return "", ErrMembershipForbidden
	}
	var role string
	err := tx.QueryRow(ctx, `SELECT m.role FROM workspace_memberships m JOIN users u ON u.id = m.user_id
		WHERE m.tenant_id = $1 AND m.user_id = $2 AND m.status = 'active' AND u.status = 'active'`, tenant, actor).Scan(&role)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", ErrMembershipForbidden
	}
	if err != nil {
		return "", err
	}
	if role != "owner" && role != "admin" {
		return "", ErrMembershipForbidden
	}
	return role, nil
}

func (u *Users) Members(ctx context.Context, tenant, actor uuid.UUID) ([]Member, error) {
	out := []Member{}
	err := pg.InTenantTx(ctx, u.pool, tenant.String(), func(tx pgx.Tx) error {
		// The strand override's gate, read without a lock and before the
		// workspace's, where a transaction that locks contract_state takes
		// it (DB23). managedTx's plain read below comes after the
		// workspace's lock on purpose: it needs the mode as it is then.
		mailed, err := ownersMailedTx(ctx, tx, tenant)
		if err != nil {
			return err
		}
		role, err := lockWorkspaceManager(ctx, tx, tenant, actor)
		if err != nil {
			return err
		}
		managed, err := managedTx(ctx, tx, tenant)
		if err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `SELECT u.id,u.email,m.role,m.status,m.created_at,
			m.role='owner' AND m.status='active' AND u.status='active' AND
			(SELECT count(*) FROM workspace_memberships owners JOIN users identities ON identities.id=owners.user_id
			 WHERE owners.tenant_id=$1 AND owners.role='owner' AND owners.status='active' AND identities.status='active') <= 1,
 u.name,u.avatar,
 coalesce((SELECT jsonb_agg(jsonb_build_object('device_id',access.id,'label',access.label,'pn',coalesce(access.pn,''),'has_key',access.has_key,'read',access.can_read,'send',access.can_send,'manage',access.can_manage) ORDER BY access.label,access.id)
 FROM (SELECT d.id,d.label,d.pn,
 EXISTS(SELECT 1 FROM device_key_grants g WHERE g.device_id=d.id AND g.user_id=u.id AND g.epoch=d.current_epoch) AS has_key,
 coalesce(p.can_read,false) AS can_read,coalesce(p.can_send,false) AS can_send,
 (m.role IN ('owner','admin') OR coalesce(p.can_manage,false)) AS can_manage
 FROM devices d LEFT JOIN device_permissions p ON p.device_id=d.id AND p.user_id=u.id AND p.tenant_id=$1
 WHERE d.tenant_id=$1 AND m.status='active' AND u.status='active') access
 WHERE access.has_key OR access.can_read OR access.can_send OR access.can_manage),'[]'::jsonb)
			FROM workspace_memberships m JOIN users u ON u.id = m.user_id
			WHERE m.tenant_id = $1 ORDER BY m.created_at,u.id`, tenant)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var member Member
			var devices []byte
			if err := rows.Scan(&member.ID, &member.Email, &member.Role, &member.Status, &member.CreatedAt, &member.LastOwner, &member.Name, &member.Avatar, &devices); err != nil {
				return err
			}
			if err := json.Unmarshal(devices, &member.DeviceAccess); err != nil {
				return err
			}
			if member.Role == RoleService {
				member.Email = ServiceName(User{Email: member.Email, Role: RoleService})
			}
			out = append(out, member)
		}
		if err := rows.Err(); err != nil {
			return err
		}
		rows.Close()
		stranding, err := memberStrandsTx(ctx, tx, tenant)
		if err != nil {
			return err
		}
		for i := range out {
			if numbers, ok := stranding[out[i].ID]; ok {
				if role == "owner" {
					out[i].LastKeyHolderOfDeleted = numbers
				} else {
					out[i].LastKeyHolderOfDeletedAny = true
				}
			}
			out[i].StrandOverride = role == "owner" && mailed && !managed
		}
		return nil
	})
	return out, err
}

// memberStrandsTx is, for each member of the workspace whose removal or
// disable strandCheckTx would refuse with ErrLastReaderOfDeleted, the
// deleted numbers it names: one read of lastHoldersSQL, classified with
// the quarantine scope open as strandCheckTx classifies one member's. A
// member who would strand a live number, or one this workspace cannot see
// (failing closed, as there), is left out: that act is
// ErrLastDeviceReader, whatever the flag.
func memberStrandsTx(ctx context.Context, tx pgx.Tx, tenant uuid.UUID) (map[uuid.UUID][]DeletedNumberRef, error) {
	out := map[uuid.UUID][]DeletedNumberRef{}
	live := map[uuid.UUID]bool{}
	err := withQuarantine(ctx, tx, func() error {
		rows, err := tx.Query(ctx, `SELECT h.user_id, h.device_id, d.id IS NOT NULL AND d.deleted_at IS NOT NULL,
			coalesce(d.label, ''), coalesce(d.push_name, ''), coalesce(d.pn, ''), `+purgeShownSQL("d")+`
			FROM `+lastHoldersSQL+` h LEFT JOIN devices d ON d.id = h.device_id
			ORDER BY h.user_id, h.device_id`, tenant)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var user uuid.UUID
			var n DeletedNumberRef
			var deleted bool
			var purgeAfter *time.Time
			if err := rows.Scan(&user, &n.DeviceID, &deleted, &n.Label, &n.PushName, &n.PN, &purgeAfter); err != nil {
				return err
			}
			if !deleted || purgeAfter == nil {
				live[user] = true
				continue
			}
			n.PurgeAfter = *purgeAfter
			out[user] = append(out[user], n)
		}
		return rows.Err()
	})
	for user := range live {
		delete(out, user)
	}
	return out, err
}

// UpdateMember changes a complete role/status pair. Service identities cannot
// be converted into people, or vice versa. Disabling strips grants and machine
// credentials; re-enabling never silently restores them. Where the platform
// manages the members a person's change is ErrManagedElsewhere, whatever it
// asks for (refuseManagedTx).
func (u *Users) UpdateMember(ctx context.Context, tenant, actor, target uuid.UUID, role, status string) error {
	return u.updateMember(ctx, tenant, actor, target, role, status, false)
}

// UpdateMemberStrandDeleted is UpdateMember with the owner's strand
// override (decision 0040; the plan's DB13): a disable that would strand
// numbers that are all deleted goes on where the platform will mail the
// workspace's other owners (holdOwnersMailedTx), and records item.stranded
// with the cause disabled for each (strandTx). Anyone but an owner, by
// live role under the lock, gets ErrOwnerOnly; outside the gate release
// A's ErrLastReaderOfDeleted stands; a live number is never stranded
// (ErrLastDeviceReader). The caller has checked the owner's recent
// step-up. ErrWorkspaceBusy is an act that gave up waiting for the
// workspace, with the gate open.
func (u *Users) UpdateMemberStrandDeleted(ctx context.Context, tenant, actor, target uuid.UUID, role, status string) error {
	return u.updateMember(ctx, tenant, actor, target, role, status, true)
}

func (u *Users) updateMember(ctx context.Context, tenant, actor, target uuid.UUID, role, status string, strandDeleted bool) error {
	if (role != "owner" && role != "admin" && role != "member" && role != RoleService) || (status != "active" && status != "disabled") {
		return ErrInvalidMembership
	}
	return strandBusy(pg.InTenantTx(ctx, u.pool, tenant.String(), func(tx pgx.Tx) error {
		override, err := strandGateTx(ctx, tx, tenant, strandDeleted)
		if err != nil {
			return err
		}
		actorRole, err := lockWorkspaceManager(ctx, tx, tenant, actor)
		if err != nil {
			return err
		}
		if strandDeleted && actorRole != "owner" {
			return ErrOwnerOnly
		}
		var oldRole, oldStatus string
		err = tx.QueryRow(ctx, `SELECT role,status FROM workspace_memberships WHERE tenant_id=$1 AND user_id=$2`, tenant, target).Scan(&oldRole, &oldStatus)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if err := refuseManagedTx(ctx, tx, tenant, oldRole, strandDeleted); err != nil {
			return err
		}
		if (oldRole == RoleService) != (role == RoleService) {
			return ErrInvalidMembership
		}
		if actorRole != "owner" && (oldRole == "owner" || oldRole == "admin" || role == "owner" || role == "admin") {
			return ErrMembershipForbidden
		}
		if oldRole == role && oldStatus == status {
			return nil
		}
		if oldRole == "owner" && oldStatus == "active" && (role != "owner" || status != "active") {
			if err := requireOtherOwner(ctx, tx, tenant, target); err != nil {
				return err
			}
		}
		if status == "disabled" {
			stranded, err := strandCheckTx(ctx, tx, tenant, target, actorRole, override)
			if err != nil {
				return err
			}
			// What the numbers lose is read before the membership changes.
			if err := strandTx(ctx, tx, tenant, actor, target, strandDisabled, stranded); err != nil {
				return err
			}
			// A disabled consenter's connections end with their access, and
			// a disabled connection service account ends its connection.
			if err := endConnectionsOfMemberTx(ctx, tx, tenant, target, false); err != nil {
				return err
			}
		}
		if _, err := tx.Exec(ctx, `UPDATE workspace_memberships SET role=$3,status=$4 WHERE tenant_id=$1 AND user_id=$2`, tenant, target, role, status); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE sessions SET revoked_at=now() WHERE tenant_id=$1 AND user_id=$2 AND revoked_at IS NULL`, tenant, target); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE invites SET expires_at=now() WHERE tenant_id=$1 AND created_by=$2 AND completed_at IS NULL`, tenant, target); err != nil {
			return err
		}
		if status == "disabled" {
			if _, err := tx.Exec(ctx, `DELETE FROM device_permissions WHERE tenant_id=$1 AND user_id=$2`, tenant, target); err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, `DELETE FROM device_key_grants WHERE tenant_id=$1 AND user_id=$2`, tenant, target); err != nil {
				return err
			}
			// The keys the person created go too, as a removal revokes
			// them: a key verifies by itself, and one with no acts_as would
			// otherwise go on reading every number, a recovered one included.
			if _, err := tx.Exec(ctx, `UPDATE api_keys SET revoked_at=now() WHERE tenant_id=$1
				AND (acts_as=$2 OR created_by=$2) AND revoked_at IS NULL`, tenant, target); err != nil {
				return err
			}
		}
		return nil
	}))
}

// refuseManagedTx refuses a change of a membership the platform decides
// (ErrManagedElsewhere): a person's, by the role stored, and any strand
// override. A service account's stays Wappie's. The caller holds the
// workspace's row lock.
func refuseManagedTx(ctx context.Context, tx pgx.Tx, tenant uuid.UUID, role string, strandDeleted bool) error {
	if role == RoleService && !strandDeleted {
		return nil
	}
	managed, err := managedTx(ctx, tx, tenant)
	if err != nil {
		return err
	}
	if managed {
		return ErrManagedElsewhere
	}
	return nil
}

// strandGateTx is holdOwnersMailedTx for an act that asks for the strand
// override, and false, reading nothing, for one that does not.
func strandGateTx(ctx context.Context, tx pgx.Tx, tenant uuid.UUID, strandDeleted bool) (bool, error) {
	if !strandDeleted {
		return false, nil
	}
	return holdOwnersMailedTx(ctx, tx, tenant)
}

// requireOtherOwner runs under the workspace lock, before access is removed.
// The personal owner is covered too: a personal space has no other human owner.
func requireOtherOwner(ctx context.Context, tx pgx.Tx, tenant, target uuid.UUID) error {
	backup, err := otherActiveOwnerTx(ctx, tx, tenant, []uuid.UUID{target})
	if err != nil {
		return err
	}
	if !backup {
		return ErrLastOwner
	}
	return nil
}

// RemoveMember deletes only this workspace membership. The identity, personal
// workspace and other memberships remain. Unlike disabling, removal requires a
// fresh invitation to join again and never restores previous credentials.
// A person where the platform manages the members is ErrManagedElsewhere.
func (u *Users) RemoveMember(ctx context.Context, tenant, actor, target uuid.UUID) error {
	return u.removeMember(ctx, tenant, actor, target, false)
}

// RemoveMemberStrandDeleted is RemoveMember with the owner's strand
// override, as UpdateMemberStrandDeleted is UpdateMember's: each deleted
// number it strands records item.stranded with the cause revoked.
func (u *Users) RemoveMemberStrandDeleted(ctx context.Context, tenant, actor, target uuid.UUID) error {
	return u.removeMember(ctx, tenant, actor, target, true)
}

func (u *Users) removeMember(ctx context.Context, tenant, actor, target uuid.UUID, strandDeleted bool) error {
	return strandBusy(pg.InTenantTx(ctx, u.pool, tenant.String(), func(tx pgx.Tx) error {
		override, err := strandGateTx(ctx, tx, tenant, strandDeleted)
		if err != nil {
			return err
		}
		actorRole, err := lockWorkspaceManager(ctx, tx, tenant, actor)
		if err != nil {
			return err
		}
		if strandDeleted && actorRole != "owner" {
			return ErrOwnerOnly
		}
		var role, status, email string
		err = tx.QueryRow(ctx, `SELECT m.role,m.status,u.email FROM workspace_memberships m JOIN users u ON u.id=m.user_id
			WHERE m.tenant_id=$1 AND m.user_id=$2`, tenant, target).Scan(&role, &status, &email)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if err := refuseManagedTx(ctx, tx, tenant, role, strandDeleted); err != nil {
			return err
		}
		if actorRole != "owner" && (role == "owner" || role == "admin") {
			return ErrMembershipForbidden
		}
		if role == "owner" && status == "active" {
			if err := requireOtherOwner(ctx, tx, tenant, target); err != nil {
				return err
			}
		}
		stranded, err := strandCheckTx(ctx, tx, tenant, target, actorRole, override)
		if err != nil {
			return err
		}
		// What the numbers lose is read before the membership goes.
		if err := strandTx(ctx, tx, tenant, actor, target, strandRevoked, stranded); err != nil {
			return err
		}
		_, err = removeMembershipTx(ctx, tx, tenant, target, email)
		return err
	}))
}

// removeMembershipTx is a removal's effects, after its refusals and its
// strandings: the connections the member is part of end, the history keeps
// the address, the member's sessions in the workspace end, their pending
// invitations (and those to their address) are revoked, every key they
// created or that acts as them is revoked, their grants go, and the
// membership goes with what its foreign keys cascade (permissions, reading
// preferences). It returns the connections it ended, for their readers to
// be told. The caller holds app.tenant_id = tenant and the workspace's row
// lock.
func removeMembershipTx(ctx context.Context, tx pgx.Tx, tenant, target uuid.UUID, email string) ([]EndedConnection, error) {
	// A consent does not outlive the person who gave it in this
	// workspace, and a connection does not outlive its service account.
	ended, err := endConnectionsOfMemberListTx(ctx, tx, tenant, target, true)
	if err != nil {
		return nil, err
	}
	// Keep attribution for previously issued tokens and other members' key
	// grants. A snapshot avoids granting access to the former member's profile.
	if _, err := tx.Exec(ctx, `INSERT INTO workspace_member_history(tenant_id,user_id,email) VALUES($1,$2,$3)
		ON CONFLICT(tenant_id,user_id) DO UPDATE SET email=excluded.email,removed_at=now()`, tenant, target, email); err != nil {
		return nil, err
	}
	if _, err := tx.Exec(ctx, `UPDATE sessions SET revoked_at=now() WHERE tenant_id=$1 AND user_id=$2 AND revoked_at IS NULL`, tenant, target); err != nil {
		return nil, err
	}
	// An old invitation must not silently undo the removal. Accepted and
	// unrelated invitations remain historical records, managed separately.
	if _, err := tx.Exec(ctx, `UPDATE invites SET revoked_at=now() WHERE tenant_id=$1
		AND (created_by=$2 OR email=$3) AND completed_at IS NULL AND revoked_at IS NULL`, tenant, target, email); err != nil {
		return nil, err
	}
	// Unbound workspace tokens may also have been created by this person.
	// Revoking only acts_as would leave those known credentials usable.
	if _, err := tx.Exec(ctx, `UPDATE api_keys SET revoked_at=now() WHERE tenant_id=$1
		AND (acts_as=$2 OR created_by=$2) AND revoked_at IS NULL`, tenant, target); err != nil {
		return nil, err
	}
	if _, err := tx.Exec(ctx, `DELETE FROM device_key_grants WHERE tenant_id=$1 AND user_id=$2`, tenant, target); err != nil {
		return nil, err
	}
	// Membership foreign keys also remove device permissions and reading
	// preferences; no credentials or settings in another workspace cascade.
	if _, err := tx.Exec(ctx, `DELETE FROM workspace_memberships WHERE tenant_id=$1 AND user_id=$2`, tenant, target); err != nil {
		return nil, err
	}
	return ended, nil
}

// removeServiceAccountTx revokes every key acting as a service account and
// deletes its grants, permissions and membership in this workspace, without
// requireRemainingReader: a connection service account's grants are copies
// sealed to a key that lives in a reader, never an archive's last envelope.
// Only a service account is removed this way; a person's membership is
// refused. Idempotent. The caller holds pg.InTenantTx(tenant) and the
// tenants row lock.
func removeServiceAccountTx(ctx context.Context, tx pgx.Tx, tenant, service uuid.UUID) error {
	var role string
	err := tx.QueryRow(ctx, `SELECT role FROM users WHERE id=$1`, service).Scan(&role)
	if errors.Is(err, pgx.ErrNoRows) || err == nil && role != RoleService {
		return ErrInvalidMembership
	}
	if err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `UPDATE api_keys SET revoked_at=now() WHERE tenant_id=$1 AND acts_as=$2 AND revoked_at IS NULL`, tenant, service); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `DELETE FROM device_key_grants WHERE tenant_id=$1 AND user_id=$2`, tenant, service); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `DELETE FROM device_permissions WHERE tenant_id=$1 AND user_id=$2`, tenant, service); err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `DELETE FROM workspace_memberships WHERE tenant_id=$1 AND user_id=$2 AND role='service'`, tenant, service)
	return err
}

// InviteMember issues a seven-day, one-use invitation without delivering it.
func (u *Users) InviteMember(ctx context.Context, tenant, actor uuid.UUID, role, email string) (string, error) {
	secret, _, err := u.NewMemberInvitation(ctx, tenant, actor, role, email)
	return secret, err
}
