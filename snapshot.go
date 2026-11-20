package perm

import (
	"context"
	"errors"
)

var errRevisionChanged = errors.New("perm: application configuration is changing; retry request")

type snapshot struct {
	app           App
	permissions   map[string]Permission
	resources     []Resource
	menuResources map[string]Resource
	rules         map[string]DataRule
	links         map[string][]string
	bound         map[string]bool
	menus         map[string]Menu
	menuLinks     []MenuPermission
	roles         map[string]bool
	contributors  map[string]Contributor
	active        bitmap
	routes        *routes
}

func (c *Client) snapshot(ctx context.Context, app string) (*snapshot, error) {
	if !validCode(app) {
		return nil, ErrInvalid
	}
	if c.cache == nil {
		return c.loadSnapshot(ctx, app)
	}
	rev, e := c.version(ctx, app)
	if e != nil {
		return nil, e
	}
	key := factKey(app, rev, "snapshot", "")
	if s, ok := c.snapshots.Get(key); ok {
		return s, nil
	}
	ch := c.flight.DoChan(key, func() (any, error) {
		if s, ok := c.snapshots.Get(key); ok {
			return s, nil
		}
		s, e := c.loadSnapshot(ctx, app)
		if e != nil {
			return nil, e
		}
		c.snapshots.Set(factKey(app, s.app.Revision, "snapshot", ""), s)
		return s, nil
	})
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case r := <-ch:
		if r.Err != nil {
			return nil, r.Err
		}
		return r.Val.(*snapshot), nil
	}
}
func (c *Client) loadSnapshot(ctx context.Context, app string) (*snapshot, error) {
	for range 4 {
		s, e := c.readSnapshot(ctx, app)
		if e != nil {
			return nil, e
		}
		e = s.checkRevision(ctx, c.store)
		if e == nil {
			return s, nil
		}
		if e != errRevisionChanged {
			return nil, e
		}
	}
	return nil, errRevisionChanged
}

func (s *snapshot) checkRevision(ctx context.Context, r Reader) error {
	a, e := one[App](ctx, r, where(s.app.AppCode))
	if e != nil {
		return e
	}
	if a.Revision != s.app.Revision {
		return errRevisionChanged
	}
	return nil
}

// snapshotRows 只接受属于快照版本的授权事实。版本在事务内递增，因此读完后校验即可。
func snapshotRows[T any](ctx context.Context, r Reader, s *snapshot, f Filter) ([]T, error) {
	rows, e := many[T](ctx, r, f)
	if e != nil {
		return nil, e
	}
	if e = s.checkRevision(ctx, r); e != nil {
		return nil, e
	}
	return rows, nil
}

func (c *Client) readSnapshot(ctx context.Context, app string) (*snapshot, error) {
	a, e := one[App](ctx, c.store, where(app))
	if e != nil {
		return nil, e
	}
	s := &snapshot{app: a, permissions: map[string]Permission{}, rules: map[string]DataRule{}, links: map[string][]string{}, bound: map[string]bool{}, menus: map[string]Menu{}, roles: map[string]bool{}, contributors: map[string]Contributor{}}
	if a.Status != Enabled {
		return s, nil
	}
	ps, e := many[Permission](ctx, c.store, where(app))
	if e != nil {
		return nil, e
	}
	for _, p := range ps {
		s.permissions[p.PermissionCode] = p
		if p.Status == Enabled {
			s.active.set(p.PermUID)
		}
	}
	rs, e := many[Resource](ctx, c.store, where(app))
	if e != nil {
		return nil, e
	}
	for _, r := range rs {
		p, ok := s.permissions[r.PermissionCode]
		if ok && p.Status == Enabled && r.Status == Enabled {
			s.resources = append(s.resources, r)
		}
	}
	s.menuResources = map[string]Resource{}
	for _, r := range rs {
		if r.ResourceType == MenuResource {
			s.menuResources[r.PermissionCode] = r
		}
	}
	ds, e := many[DataRule](ctx, c.store, where(app))
	if e != nil {
		return nil, e
	}
	for _, d := range ds {
		if d.Status == Enabled {
			s.rules[d.RuleCode] = d
		}
	}
	ls, e := many[PermissionDataRule](ctx, c.store, where(app))
	if e != nil {
		return nil, e
	}
	for _, l := range ls {
		s.links[l.PermissionCode] = append(s.links[l.PermissionCode], l.RuleCode)
		s.bound[l.RuleCode] = true
	}
	ms, e := many[Menu](ctx, c.store, where(app))
	if e != nil {
		return nil, e
	}
	for _, m := range ms {
		s.menus[m.MenuCode] = m
	}
	s.menuLinks, e = many[MenuPermission](ctx, c.store, where(app))
	if e != nil {
		return nil, e
	}
	roles, e := many[RoleInfo](ctx, c.store, where(app))
	if e != nil {
		return nil, e
	}
	for _, r := range roles {
		if r.Status == Enabled {
			s.roles[r.RoleCode] = true
		}
	}
	ts, e := many[SubjectType](ctx, c.store, where(app))
	if e != nil {
		return nil, e
	}
	for _, t := range ts {
		s.contributors[t.SubjectType] = t.Contributor
	}
	s.routes, e = buildRoutes(c.style, rs)
	if e != nil {
		return nil, e
	}
	for key := range s.routes.permissions {
		s.routes.permissions[key] = nil
	}
	for _, r := range s.resources {
		if r.ResourceType == API {
			s.routes.permissions[r.ResourceKey] = append(s.routes.permissions[r.ResourceKey], r.PermissionCode)
		}
	}
	return s, e
}
