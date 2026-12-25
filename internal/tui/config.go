package tui

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"gopkg.in/yaml.v3"

	"kudzu/internal/config"
	"kudzu/internal/control"
	"kudzu/internal/cores"
	"kudzu/internal/filter"
	"kudzu/internal/link"
)

type (
	configMsg struct {
		doc *control.ConfigDoc
		err error
	}
	putMsg struct {
		res control.ActionResult
		err error
	}
	editorDoneMsg struct {
		path string
		err  error
	}
)

type pane int

const (
	paneSubs pane = iota
	paneLinks
	panePools
	paneChains
	paneListeners
	numPanes
)

var paneNames = [numPanes]string{"Subscriptions", "Links", "Pools", "Chains", "Listeners"}

// configEditor is the Config tab. It edits the spec keys that make the chains
// (subscriptions, links, pools, chains) and the listeners feeding them as
// typed values and writes only the keys that changed back into the file as
// read, so every other key, comment and inline Core document stays as it
// was. Anything else is edited as text in $EDITOR.
type configEditor struct {
	loaded, loading bool
	loadErr         error
	doc             *control.ConfigDoc
	// base is the text the typed edits apply to: the file as read, or as it
	// came back from $EDITOR.
	base string
	// raw is $EDITOR's text when it does not parse; the panes are then
	// unavailable until it is fixed.
	raw    string
	rawErr error

	// cat parses links, from the file's cores (catKey); the built-in ones
	// when those do not load.
	cat    *cores.Catalog
	catKey string

	subs    []config.SubscriptionConfig
	links   []string
	pools   map[string]config.PoolConfig
	chains  map[string][]string
	changed map[string]bool
	// listeners are the file's, or the defaults when it has none (implicit);
	// the defaults are written out on the first listener edit.
	listeners []config.ListenerConfig
	implicit  bool

	content string // what a write sends
	verr    error  // content's validation error
	dirty   bool

	pane pane
	cur  [numPanes]int
	form *form

	diff    []string
	diffOff int
	writing bool
}

func newConfigEditor() configEditor {
	return configEditor{changed: map[string]bool{}}
}

func (c *configEditor) load(m *Model) tea.Cmd {
	api := m.api
	return func() tea.Msg {
		d, err := call(api.Config)
		return configMsg{doc: d, err: err}
	}
}

// loadCatalog loads the catalog of text's cores, unless it is the one
// loaded already.
func (c *configEditor) loadCatalog(text string) {
	var cc config.CoresConfig
	if cfg, err := config.Parse([]byte(text)); err == nil {
		cc = cfg.Cores
	}
	key := fmt.Sprintf("%+v", cc)
	if c.cat != nil && key == c.catKey {
		return
	}
	cat, err := cores.Load(cc)
	if err != nil {
		cat, err = cores.Load(config.CoresConfig{})
	}
	if err == nil {
		c.cat, c.catKey = cat, key
	}
}

// parseLink parses raw with the file's cores.
func (c *configEditor) parseLink(raw string) (*link.ProxyLink, error) {
	if c.cat == nil {
		return nil, errors.New("no core catalog to parse links with")
	}
	ls, err := c.cat.ParseLink(raw)
	if err != nil {
		return nil, err
	}
	return ls[0], nil
}

// open starts editing text (the daemon's file, or $EDITOR's output).
func (c *configEditor) open(text string) error {
	ed, err := config.ParseEditable([]byte(text))
	if err != nil {
		return err
	}
	var subs []config.SubscriptionConfig
	var links []string
	var pools map[string]config.PoolConfig
	var chains map[string][]string
	var listeners []config.ListenerConfig
	for key, v := range map[string]any{"subscriptions": &subs, "links": &links, "pools": &pools, "chains": &chains, "listeners": &listeners} {
		if _, err := ed.Get(key, v); err != nil {
			return fmt.Errorf("spec.%s: %w", key, err)
		}
	}
	c.base, c.raw, c.rawErr = text, "", nil
	c.loadCatalog(text)
	c.subs, c.links, c.pools, c.chains = subs, links, pools, chains
	c.listeners, c.implicit = listeners, listeners == nil
	if c.implicit {
		// What Config.Defaults runs when the file has no listeners.
		c.listeners = []config.ListenerConfig{
			{Name: config.ListenerHTTP, Type: config.ListenerHTTP},
			{Name: config.ListenerSOCKS, Type: config.ListenerSOCKS},
		}
	}
	if c.pools == nil {
		c.pools = map[string]config.PoolConfig{}
	}
	if c.chains == nil {
		c.chains = map[string][]string{}
	}
	c.changed = map[string]bool{}
	c.render()
	return nil
}

// subYAML writes a subscription without its unset keys.
type subYAML struct {
	URL       string            `yaml:"url"`
	Name      string            `yaml:"name,omitempty"`
	UserAgent string            `yaml:"userAgent,omitempty"`
	Headers   map[string]string `yaml:"headers,omitempty"`
	Filter    *filter.Filter    `yaml:"filter,omitempty"`
}

// render applies the changed keys to base, giving the content a write sends,
// and validates it.
func (c *configEditor) render() {
	defer func() { c.dirty = c.doc != nil && c.content != c.doc.Content }()
	if c.raw != "" {
		c.content, c.verr = c.raw, c.rawErr
		return
	}
	ed, err := config.ParseEditable([]byte(c.base))
	if err != nil {
		c.content, c.verr = c.base, err
		return
	}
	ls := make([]listenerYAML, len(c.listeners))
	for i, l := range c.listeners {
		ls[i] = toListenerYAML(l)
	}
	set := map[string]any{"links": c.links, "pools": c.pools, "chains": c.chains, "listeners": ls}
	subs := make([]subYAML, len(c.subs))
	for i, s := range c.subs {
		subs[i] = subYAML{URL: s.URL, Name: s.Name, UserAgent: s.UserAgent, Headers: s.Headers, Filter: s.Filter}
	}
	set["subscriptions"] = subs
	for key, v := range set {
		if c.changed[key] {
			if err := ed.Set(key, v); err != nil {
				c.content, c.verr = c.base, err
				return
			}
		}
	}
	out, err := ed.Marshal()
	if err != nil {
		c.content, c.verr = c.base, err
		return
	}
	c.content = string(out)
	if !c.anyChanged() {
		c.content = c.base
	}
	c.verr = validate(c.content)
}

func (c *configEditor) anyChanged() bool {
	for _, v := range c.changed {
		if v {
			return true
		}
	}
	return false
}

// validate is the daemon's check short of loading cores, whose files the
// TUI's user may not be able to read; the daemon checks those on write.
func validate(content string) error {
	cfg, err := config.Parse([]byte(content))
	if err != nil {
		return err
	}
	cfg.Defaults()
	return cfg.Validate()
}

func (c *configEditor) touch(keys ...string) {
	for _, k := range keys {
		c.changed[k] = true
	}
	c.render()
}

func (c *configEditor) update(m *Model, msg tea.Msg) tea.Cmd {
	switch msg := msg.(type) {
	case configMsg:
		c.loading = false
		if msg.err != nil {
			c.loadErr = msg.err
			return nil
		}
		c.loadErr, c.doc, c.loaded = nil, msg.doc, true
		if err := c.open(msg.doc.Content); err != nil {
			c.raw, c.rawErr = msg.doc.Content, err
			c.render()
		}
	case putMsg:
		c.writing = false
		switch {
		case control.IsCode(msg.err, 409):
			m.note("the config file changed on disk since it was read: r reloads it (dropping these edits), E edits by hand", true)
		case msg.err != nil:
			m.note("write config: "+describeErr(msg.err), true)
		default:
			c.diff = nil
			m.note(msg.res.Note, false)
			return c.load(m)
		}
	case editorDoneMsg:
		defer os.Remove(msg.path)
		if msg.err != nil {
			m.note("editor: "+msg.err.Error(), true)
			return nil
		}
		text, err := os.ReadFile(msg.path)
		if err != nil {
			m.note("editor: "+err.Error(), true)
			return nil
		}
		if err := c.open(string(text)); err != nil {
			c.raw, c.rawErr = string(text), err
			c.render()
			m.note("the edited config does not parse; E to fix it", true)
			return nil
		}
		if c.dirty {
			m.note("edited; w reviews and writes it", false)
		}
	}
	return nil
}

// movePane selects the section dir away.
func (c *configEditor) movePane(dir int) {
	if c.form != nil || c.diff != nil || c.raw != "" {
		return
	}
	c.pane = pane(min(max(int(c.pane)+dir, 0), int(numPanes)-1))
}

func (c *configEditor) bindings(depth int) []binding {
	switch {
	case c.form != nil:
		return []binding{{"enter", "save"}, {"tab", "next field"}, {"esc", "cancel"}}
	case c.diff != nil:
		return []binding{{"y", "write"}, {"↑/↓", "scroll"}, {"esc", "back"}}
	case !c.loaded:
		return []binding{{"r", "retry"}}
	case c.raw != "":
		return []binding{{"E", "edit as text"}, {"r", "reload from the daemon"}}
	}
	var bs []binding
	switch depth {
	case 0:
		bs = []binding{{"←/→", "tab"}, {"↓", "sections"}}
	case 1:
		bs = []binding{{"←/→", "section"}, {"↓", "items"}}
	default:
		bs = []binding{{"↑/↓", "item"}, {"←/→", "section"}, {"enter", "edit"}}
	}
	bs = append(bs, binding{"a", "add"}, binding{"e", "edit"}, binding{"d", "delete"})
	switch c.pane {
	case panePools:
		if len(c.pools) == 0 {
			bs = append(bs, binding{"c", "create pools"})
		}
	case paneListeners:
		bs = append(bs, binding{"t", "on/off"})
	}
	return append(bs, binding{"w", "review & write"}, binding{"E", "$EDITOR"}, binding{"r", "reload"})
}

func (c *configEditor) title() string {
	t := "config"
	switch {
	case c.diff != nil:
		t = "config(diff)"
	case c.form != nil:
		t = "config(" + strings.ToLower(c.form.title) + ")"
	case c.loaded && c.raw == "":
		t = fmt.Sprintf("config(%s)[%d]", strings.ToLower(paneNames[c.pane]), c.size(c.pane))
	}
	if c.dirty {
		t += "*"
	}
	return t
}

func (c *configEditor) key(m *Model, k tea.KeyMsg) tea.Cmd {
	if c.form != nil {
		done, cmd := c.form.key(k)
		if done {
			c.form = nil
		}
		return cmd
	}
	if !c.loaded {
		if k.String() == "u" || k.String() == "r" {
			return c.load(m)
		}
		return nil
	}
	if c.diff != nil {
		return c.diffKey(m, k)
	}
	switch k.String() {
	case "u", "r":
		if c.dirty {
			m.prompt = &prompt{text: "drop these edits and reload the config? [y/N]", keys: map[string]tea.Cmd{"y": c.load(m)}}
			return nil
		}
		return c.load(m)
	case "E":
		return c.edit()
	case "w":
		switch {
		case !c.dirty:
			m.note("nothing to write", false)
		case c.verr != nil:
			m.note("fix the config first: "+c.verr.Error(), true)
		default:
			c.diff, c.diffOff = lineDiff(c.doc.Content, c.content, 3), 0
		}
		return nil
	}
	if c.raw != "" {
		if k.String() == "esc" {
			return m.escape()
		}
		return nil
	}
	switch key := k.String(); key {
	case "esc":
		return m.escape()
	case "up", "k":
		if m.depth() == 1 || c.cur[c.pane] == 0 {
			m.up()
		} else {
			c.cur[c.pane]--
		}
	case "down", "j":
		if m.depth() == 1 {
			m.down()
		} else {
			c.cur[c.pane]++
		}
	case "enter":
		if m.depth() < 2 {
			m.setDepth(2)
		} else {
			c.editItem(m)
		}
	case "a":
		c.add(m)
	case "e":
		c.editItem(m)
	case "d", "delete":
		c.del(m)
	case "c":
		if c.pane == panePools && len(c.pools) == 0 {
			c.toPools(m)
		}
	case "t", " ":
		if c.pane == paneListeners && c.cur[c.pane] < len(c.listeners) {
			l := &c.listeners[c.cur[c.pane]]
			if l.IsEnabled() {
				l.Enabled = new(bool)
			} else {
				l.Enabled = nil
			}
			c.touch("listeners")
		}
	}
	c.clamp()
	return nil
}

func (c *configEditor) diffKey(m *Model, k tea.KeyMsg) tea.Cmd {
	switch k.String() {
	case "esc", "n", "q":
		c.diff = nil
	case "up", "k":
		c.diffOff = max(c.diffOff-1, 0)
	case "down", "j":
		c.diffOff = min(c.diffOff+1, max(len(c.diff)-1, 0))
	case "pgup":
		c.diffOff = max(c.diffOff-10, 0)
	case "pgdown":
		c.diffOff = min(c.diffOff+10, max(len(c.diff)-1, 0))
	case "y":
		if c.writing {
			return nil
		}
		c.writing = true
		api, content, hash := m.api, c.content, c.doc.Hash
		return func() tea.Msg {
			res, err := call(func(ctx context.Context) (control.ActionResult, error) { return api.PutConfig(ctx, content, hash) })
			return putMsg{res: res, err: err}
		}
	}
	return nil
}

// edit opens the working config in $VISUAL/$EDITOR (vi by default).
func (c *configEditor) edit() tea.Cmd {
	f, err := os.CreateTemp("", "kudzu-config-*.yaml") // 0600: it holds credentials
	if err != nil {
		return func() tea.Msg { return editorDoneMsg{err: err} }
	}
	_, err = f.WriteString(c.content)
	f.Close()
	if err != nil {
		return func() tea.Msg { return editorDoneMsg{path: f.Name(), err: err} }
	}
	editor := os.Getenv("VISUAL")
	if editor == "" {
		editor = os.Getenv("EDITOR")
	}
	if editor == "" {
		editor = "vi"
	}
	args := append(strings.Fields(editor), f.Name())
	path := f.Name()
	return tea.ExecProcess(exec.Command(args[0], args[1:]...), func(err error) tea.Msg {
		return editorDoneMsg{path: path, err: err}
	})
}

func (c *configEditor) size(p pane) int {
	switch p {
	case paneSubs:
		return len(c.subs)
	case paneLinks:
		return len(c.links)
	case panePools:
		return len(c.pools)
	case paneListeners:
		return len(c.listeners)
	}
	return len(c.chains)
}

func (c *configEditor) clamp() {
	for p := range numPanes {
		c.cur[p] = min(max(c.cur[p], 0), max(c.size(p)-1, 0))
	}
}

func (c *configEditor) chainNames() []string {
	names := make([]string, 0, len(c.chains))
	for n := range c.chains {
		names = append(names, n)
	}
	sort.Strings(names)
	return names
}

// inAChain reports whether some chain runs pool name.
func (c *configEditor) inAChain(name string) bool {
	for _, pools := range c.chains {
		if slices.Contains(pools, name) {
			return true
		}
	}
	return false
}

// chainForm adds (name "") or edits a chain: its name and its pools in hop
// order.
func (c *configEditor) chainForm(title, name string) {
	c.form = newForm(title, []field{
		{"name", name, "e.g. main"},
		{"pools", strings.Join(c.chains[name], ", "), "pools in hop order, entry first: " + strings.Join(c.poolNames(), ", ")},
	}, func(v []string) error {
		if v[0] == "" {
			return errors.New("name: required")
		}
		if _, taken := c.chains[v[0]]; taken && v[0] != name {
			return fmt.Errorf("name: chain %q exists", v[0])
		}
		pools := splitList(v[1])
		if len(pools) == 0 {
			return errors.New("pools: a chain needs at least one")
		}
		if len(pools) > config.MaxHops {
			return fmt.Errorf("pools: a chain has at most %d hops", config.MaxHops)
		}
		for _, p := range pools {
			if _, ok := c.pools[p]; !ok {
				return fmt.Errorf("pools: no pool %q (have: %s)", p, strings.Join(c.poolNames(), ", "))
			}
		}
		keys := []string{"chains"}
		if name != "" && name != v[0] {
			delete(c.chains, name)
			if c.renameRoutes(name, v[0]) {
				keys = append(keys, "listeners")
			}
		}
		c.chains[v[0]] = pools
		c.cur[paneChains] = slices.Index(c.chainNames(), v[0])
		c.touch(keys...)
		return nil
	})
}

func (c *configEditor) poolNames() []string {
	names := make([]string, 0, len(c.pools))
	for n := range c.pools {
		names = append(names, n)
	}
	sort.Strings(names)
	return names
}

// filterText renders f as one line of YAML (flow style).
func filterText(f *filter.Filter) string {
	if f == nil {
		return ""
	}
	var n yaml.Node
	if err := n.Encode(f); err != nil {
		return ""
	}
	var flow func(*yaml.Node)
	flow = func(n *yaml.Node) {
		if n.Kind == yaml.MappingNode || n.Kind == yaml.SequenceNode {
			n.Style = yaml.FlowStyle
		}
		for _, ch := range n.Content {
			flow(ch)
		}
	}
	flow(&n)
	out, err := yaml.Marshal(&n)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}

// parseFilter reads a filter written as YAML; "" is no filter.
func parseFilter(s string) (*filter.Filter, error) {
	if s == "" {
		return nil, nil
	}
	var f filter.Filter
	if err := yaml.Unmarshal([]byte(s), &f); err != nil {
		return nil, fmt.Errorf("filter: %w", err)
	}
	if err := f.Validate(); err != nil {
		return nil, fmt.Errorf("filter: %w", err)
	}
	return &f, nil
}

const filterHint = "{field: name, op: contains, value: US}  (or: {or: [...]}, {and: [...]})"

func splitList(s string) []string {
	return strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ' ' || r == '\n' })
}

func (c *configEditor) subForm(title string, i int) {
	var s config.SubscriptionConfig
	if i >= 0 {
		s = c.subs[i]
	}
	c.form = newForm(title, []field{
		{"name", s.Name, "unique when pools are used"},
		{"url", s.URL, "https://example.com/sub"},
		{"user agent", s.UserAgent, "default"},
		{"filter", filterText(s.Filter), filterHint},
	}, func(v []string) error {
		if !strings.HasPrefix(v[1], "http://") && !strings.HasPrefix(v[1], "https://") {
			return errors.New("url: needs http:// or https://")
		}
		f, err := parseFilter(v[3])
		if err != nil {
			return err
		}
		for j, o := range c.subs {
			if j != i && v[0] != "" && o.Name == v[0] {
				return fmt.Errorf("name: %q is taken", v[0])
			}
		}
		ns := s
		ns.Name, ns.URL, ns.UserAgent, ns.Filter = v[0], v[1], v[2], f
		if i < 0 {
			c.subs = append(c.subs, ns)
			c.cur[paneSubs] = len(c.subs) - 1
			c.touch("subscriptions")
			return nil
		}
		old := c.subs[i].Name
		c.subs[i] = ns
		keys := []string{"subscriptions"}
		if old != "" && old != ns.Name && c.renameSubRefs(old, ns.Name) {
			keys = append(keys, "pools")
		}
		c.touch(keys...)
		return nil
	})
}

// renameSubRefs renames (or, with to "", removes) a subscription in the
// pools naming it, reporting whether any did.
func (c *configEditor) renameSubRefs(from, to string) bool {
	found := false
	for name, p := range c.pools {
		var subs []string
		hit := false
		for _, s := range p.Subscriptions {
			if s == from {
				hit = true
				if to == "" {
					continue
				}
				s = to
			}
			subs = append(subs, s)
		}
		if hit {
			p.Subscriptions = subs
			c.pools[name] = p
			found = true
		}
	}
	return found
}

func (c *configEditor) poolForm(title, name string) {
	p := c.pools[name]
	c.form = newForm(title, []field{
		{"name", name, "e.g. entry, exit"},
		{"subscriptions", strings.Join(p.Subscriptions, ", "), "subscription names, comma-separated"},
		{"links", strings.Join(p.Links, " "), "standalone proxy links, space-separated"},
		{"filter", filterText(p.Filter), filterHint},
	}, func(v []string) error {
		if v[0] == "" {
			return errors.New("name: required")
		}
		if _, taken := c.pools[v[0]]; taken && v[0] != name {
			return fmt.Errorf("name: pool %q exists", v[0])
		}
		subs := splitList(v[1])
		for _, s := range subs {
			if !slices.ContainsFunc(c.subs, func(sc config.SubscriptionConfig) bool { return sc.Name == s }) {
				return fmt.Errorf("subscriptions: no subscription named %q", s)
			}
		}
		links := strings.Fields(v[2])
		for _, l := range links {
			if _, err := c.parseLink(l); err != nil {
				return fmt.Errorf("links: %w", err)
			}
		}
		f, err := parseFilter(v[3])
		if err != nil {
			return err
		}
		if len(subs) == 0 && len(links) == 0 {
			return errors.New("a pool needs subscriptions or links")
		}
		keys := []string{"pools"}
		if name != "" && name != v[0] {
			delete(c.pools, name)
			for _, pools := range c.chains {
				for i, p := range pools {
					if p == name {
						pools[i] = v[0]
						keys = append(keys, "chains")
					}
				}
			}
		}
		c.pools[v[0]] = config.PoolConfig{Subscriptions: subs, Links: links, Filter: f}
		c.cur[panePools] = slices.Index(c.poolNames(), v[0])
		c.touch(keys...)
		return nil
	})
}

func (c *configEditor) add(m *Model) {
	switch c.pane {
	case paneSubs:
		c.subForm("new subscription", -1)
	case paneLinks:
		if len(c.pools) > 0 {
			m.note("with pools, standalone links go in a pool (Pools section)", true)
			return
		}
		c.form = newForm("new link", []field{{"link", "", "vless://… trojan://… ss://… tt://…"}}, func(v []string) error {
			if _, err := c.parseLink(v[0]); err != nil {
				return err
			}
			if slices.Contains(c.links, v[0]) {
				return errors.New("already listed")
			}
			c.links = append(c.links, v[0])
			c.cur[paneLinks] = len(c.links) - 1
			c.touch("links")
			return nil
		})
	case panePools:
		if len(c.pools) == 0 {
			m.note("c turns the implicit default pool into explicit pools first", true)
			return
		}
		c.poolForm("new pool", "")
	case paneChains:
		if len(c.pools) == 0 {
			m.note("without pools the one chain is the default pool alone; create pools first", true)
			return
		}
		c.chainForm("new chain", "")
	case paneListeners:
		open := func(typ string) tea.Cmd {
			return func() tea.Msg { return editDone{func() { c.listenerForm("new "+typ+" listener", -1, typ) }} }
		}
		m.prompt = &prompt{text: "listener type: [h]ttp [s]ocks [t]un [b]ridge", keys: map[string]tea.Cmd{
			"h": open(config.ListenerHTTP), "s": open(config.ListenerSOCKS), "t": open(config.ListenerTUN), "b": open(config.ListenerBridge),
		}}
	}
}

func (c *configEditor) editItem(m *Model) {
	i := c.cur[c.pane]
	if i >= c.size(c.pane) {
		return
	}
	switch c.pane {
	case paneSubs:
		c.subForm("edit subscription", i)
	case paneLinks:
		c.form = newForm("edit link", []field{{"link", c.links[i], ""}}, func(v []string) error {
			if _, err := c.parseLink(v[0]); err != nil {
				return err
			}
			c.links[i] = v[0]
			c.touch("links")
			return nil
		})
	case panePools:
		name := c.poolNames()[i]
		c.poolForm("edit pool "+name, name)
	case paneChains:
		name := c.chainNames()[i]
		c.chainForm("edit chain "+name, name)
	case paneListeners:
		l := c.listeners[i]
		c.listenerForm("edit "+l.Type+" listener "+l.Name, i, l.Type)
	}
}

func (c *configEditor) del(m *Model) {
	i := c.cur[c.pane]
	if i >= c.size(c.pane) {
		return
	}
	var what string
	var do func()
	switch c.pane {
	case paneSubs:
		s := c.subs[i]
		what = "subscription " + orURL(s)
		do = func() {
			c.subs = slices.Delete(c.subs, i, i+1)
			keys := []string{"subscriptions"}
			if s.Name != "" && c.renameSubRefs(s.Name, "") {
				keys = append(keys, "pools")
			}
			c.touch(keys...)
		}
	case paneLinks:
		what = "this link"
		do = func() {
			c.links = slices.Delete(c.links, i, i+1)
			c.touch("links")
		}
	case panePools:
		name := c.poolNames()[i]
		what = "pool " + name + " (and its hops)"
		do = func() {
			delete(c.pools, name)
			for cn, pools := range c.chains {
				pools = slices.DeleteFunc(pools, func(s string) bool { return s == name })
				if len(pools) == 0 {
					delete(c.chains, cn)
				} else {
					c.chains[cn] = pools
				}
			}
			c.touch("pools", "chains")
		}
	case paneChains:
		name := c.chainNames()[i]
		what = "chain " + name
		do = func() {
			delete(c.chains, name)
			c.touch("chains")
		}
	case paneListeners:
		what = "listener " + c.listeners[i].Name
		if c.listeners[i].Type == config.ListenerBridge {
			what += " (its bridge stays sealed until kudzu unseal)"
		}
		do = func() {
			c.listeners = slices.Delete(c.listeners, i, i+1)
			c.touch("listeners")
		}
	}
	m.prompt = &prompt{text: "delete " + what + "? [y/N]", keys: map[string]tea.Cmd{"y": func() tea.Msg {
		return editDone{do}
	}}}
}

// editDone carries an edit confirmed in a prompt back onto the update loop,
// where it is safe to change the model.
type editDone struct{ do func() }

func orURL(s config.SubscriptionConfig) string {
	if s.Name != "" {
		return s.Name
	}
	return s.URL
}

// toPools turns the implicit default pool into an explicit one, so pools
// can be added: every subscription gets a name, the top-level links move
// into the pool, and the one chain, default, is that pool alone.
func (c *configEditor) toPools(m *Model) {
	taken := map[string]bool{}
	for _, s := range c.subs {
		taken[s.Name] = true
	}
	var names []string
	for i := range c.subs {
		if c.subs[i].Name == "" {
			n := 1
			for taken[fmt.Sprintf("sub-%d", n)] {
				n++
			}
			c.subs[i].Name = fmt.Sprintf("sub-%d", n)
			taken[c.subs[i].Name] = true
		}
		names = append(names, c.subs[i].Name)
	}
	c.pools = map[string]config.PoolConfig{config.DefaultPool: {Subscriptions: names, Links: c.links}}
	c.links = nil
	c.chains = map[string][]string{config.DefaultChain: {config.DefaultPool}}
	c.touch("subscriptions", "links", "pools", "chains")
	m.note("made pool "+config.DefaultPool+" explicit; add pools and hops, then w", false)
}

func (c *configEditor) view(m *Model) string {
	switch {
	case c.loadErr != nil:
		return errStyle.Render("\n  "+describeErr(c.loadErr)) + dimStyle.Render("\n\n  r retries")
	case !c.loaded:
		return dimStyle.Render("\n  loading the config…")
	case c.form != nil:
		return c.form.view(m.innerW())
	case c.diff != nil:
		return c.diffView(m)
	}
	var b strings.Builder
	state := dimStyle.Render("no changes")
	if c.dirty {
		state = warnStyle.Render("modified")
	}
	if c.verr != nil {
		state += "  " + errStyle.Render("invalid: "+c.verr.Error())
	} else if c.dirty {
		state += "  " + okStyle.Render("valid")
	}
	fmt.Fprintf(&b, " %s  %s\n", dimStyle.Render(c.doc.Path), state)
	if c.raw != "" {
		b.WriteString("\n  " + warnStyle.Render("the config was edited as text and does not parse; E edits it again, r drops it") + "\n")
		return b.String()
	}
	var tabs []string
	for p, n := range paneNames {
		label := fmt.Sprintf(" %s (%d) ", n, c.size(pane(p)))
		switch {
		case pane(p) == c.pane && m.depth() == 1:
			label = selStyle.Render(label)
		case pane(p) == c.pane:
			label = openTabStyle.Render(label)
		}
		tabs = append(tabs, m.zones.mark(fmt.Sprintf("pane/%d", p), label))
	}
	b.WriteString(" " + strings.Join(tabs, " ") + "\n\n")

	var rows []string
	switch c.pane {
	case paneSubs:
		for _, s := range c.subs {
			row := pad(control.OrOff(s.Name), 16) + " " + s.URL
			if s.Filter != nil {
				row += dimStyle.Render("  filter " + filterText(s.Filter))
			}
			rows = append(rows, row)
		}
	case paneLinks:
		if len(c.pools) > 0 {
			b.WriteString(dimStyle.Render("  with pools, standalone links belong to a pool") + "\n")
		}
		for _, l := range c.links {
			label := l
			if pl, err := c.parseLink(l); err == nil {
				label = pad(pl.Name, 24) + " " + dimStyle.Render(fmt.Sprintf("%s %s:%d", pl.Protocol, pl.Host, pl.Port))
			}
			rows = append(rows, label)
		}
	case panePools:
		if len(c.pools) == 0 {
			b.WriteString(dimStyle.Render("  no pools: every subscription and link is one implicit pool, run as a single hop") + "\n")
			b.WriteString(dimStyle.Render("  c makes it explicit, so pools and hops can be added") + "\n")
		}
		for _, n := range c.poolNames() {
			p := c.pools[n]
			row := pad(n, 16) + fmt.Sprintf(" subs: %s · links: %d", control.OrOff(strings.Join(p.Subscriptions, ", ")), len(p.Links))
			if p.Filter != nil {
				row += dimStyle.Render("  filter " + filterText(p.Filter))
			}
			if !c.inAChain(n) {
				row += warnStyle.Render("  (in no chain)")
			}
			rows = append(rows, row)
		}
	case paneChains:
		if len(c.pools) == 0 {
			b.WriteString(dimStyle.Render("  the one chain is "+config.DefaultChain+": ["+config.DefaultPool+"]") + "\n")
		}
		for _, n := range c.chainNames() {
			rows = append(rows, pad(n, 16)+" "+strings.Join(c.chains[n], " ─▶ "))
		}
	case paneListeners:
		if c.implicit && !c.changed["listeners"] {
			b.WriteString(dimStyle.Render("  no listeners in the file: these are the defaults; any edit writes them out") + "\n")
		}
		chains := c.resolved().ChainNames()
		for _, l := range c.listeners {
			route := l.Route
			if route == "" && len(chains) == 1 {
				route = chains[0] + dimStyle.Render(" (default)")
			}
			row := pad(l.Name, 16) + " " + pad(l.Type, 6) + " " + pad(listenerBind(l), 24) + " ─▶ " + control.OrOff(route)
			if l.Type == config.ListenerBridge {
				extra := "tun " + cmp.Or(l.Tun, "auto")
				if l.DHCP != nil {
					extra += " · dhcp " + l.DHCP.Range
				}
				row += dimStyle.Render("  " + extra)
			}
			if !l.IsEnabled() {
				row = dimStyle.Render(row + "  (off)")
			}
			rows = append(rows, row)
		}
	}
	if len(rows) == 0 {
		b.WriteString(dimStyle.Render("  (empty) a adds one") + "\n")
	}
	avail := max(m.innerH()-4, 1)
	top := max(c.cur[c.pane]-avail+1, 0)
	for i := top; i < len(rows) && i < top+avail; i++ {
		row := "  " + rows[i]
		switch {
		case i == c.cur[c.pane] && m.depth() == 2:
			row = selStyle.Render(pad(row, m.innerW()))
		case i == c.cur[c.pane]:
			row = curStyle.Render(row)
		}
		b.WriteString(m.zones.mark(fmt.Sprintf("row/config/%d", i), row) + "\n")
	}
	return b.String()
}

// resolved is the chains part of the config being edited, for resolving
// listener routes.
func (c *configEditor) resolved() *config.Config {
	return &config.Config{Subscriptions: c.subs, Links: c.links, Pools: c.pools, Chains: c.chains}
}

// renameRoutes points the listeners routed to chain from (its exit or one of
// its hops) at chain to, reporting whether any were.
func (c *configEditor) renameRoutes(from, to string) bool {
	found := false
	for i := range c.listeners {
		l := &c.listeners[i]
		name, hop, hasHop := strings.Cut(l.Route, "/")
		if name != from {
			continue
		}
		l.Route = to
		if hasHop {
			l.Route += "/" + hop
		}
		found = true
	}
	return found
}

// listenerBind is what a listener binds, with the default filled in when the
// file leaves it unset.
func listenerBind(l config.ListenerConfig) string {
	switch l.Type {
	case config.ListenerTUN:
		dev, addr := cmp.Or(l.Device, "tun0"), cmp.Or(l.Address, "10.0.0.1/24")
		return dev + " " + addr
	case config.ListenerBridge:
		return l.Device + " " + l.Address
	case config.ListenerSOCKS:
		return cmp.Or(l.Listen, "127.0.0.1:1080")
	}
	return cmp.Or(l.Listen, "127.0.0.1:8080")
}

// listenerYAML writes a listener without its unset keys, a DHCP lease as
// written by hand.
type listenerYAML struct {
	Name       string    `yaml:"name,omitempty"`
	Type       string    `yaml:"type"`
	Enabled    *bool     `yaml:"enabled,omitempty"`
	Listen     string    `yaml:"listen,omitempty"`
	Device     string    `yaml:"device,omitempty"`
	Address    string    `yaml:"address,omitempty"`
	MTU        int       `yaml:"mtu,omitempty"`
	Tun        string    `yaml:"tun,omitempty"`
	Create     bool      `yaml:"create,omitempty"`
	RouteTable int       `yaml:"routeTable,omitempty"`
	DHCP       *dhcpYAML `yaml:"dhcp,omitempty"`
	Route      string    `yaml:"route,omitempty"`
}

type dhcpYAML struct {
	Range        string            `yaml:"range"`
	DNS          []string          `yaml:"dns,omitempty,flow"`
	Lease        string            `yaml:"lease,omitempty"`
	MTU          int               `yaml:"mtu,omitempty"`
	Reservations map[string]string `yaml:"reservations,omitempty"`
}

func toListenerYAML(l config.ListenerConfig) listenerYAML {
	out := listenerYAML{Name: l.Name, Type: l.Type, Enabled: l.Enabled, Listen: l.Listen, Device: l.Device, Address: l.Address, MTU: l.MTU,
		Tun: l.Tun, Create: l.Create, RouteTable: l.RouteTable, Route: l.Route}
	if d := l.DHCP; d != nil {
		out.DHCP = &dhcpYAML{Range: d.Range, DNS: d.DNS, Lease: durationText(d.Lease), MTU: d.MTU, Reservations: d.Reservations}
	}
	return out
}

// durationText writes d as it would be written by hand: 12h, not 12h0m0s.
func durationText(d time.Duration) string {
	if d == 0 {
		return ""
	}
	s := d.String()
	if strings.HasSuffix(s, "m0s") {
		s = strings.TrimSuffix(s, "0s")
	}
	if strings.HasSuffix(s, "h0m") {
		s = strings.TrimSuffix(s, "0m")
	}
	return s
}

// parseYesNo reads a yes/no field; "" is def.
func parseYesNo(label, v string, def bool) (bool, error) {
	switch strings.ToLower(v) {
	case "":
		return def, nil
	case "yes", "y", "true", "on":
		return true, nil
	case "no", "n", "false", "off":
		return false, nil
	}
	return false, fmt.Errorf("%s: yes or no", label)
}

// optInt reads an optional number field in [lo, hi]; "" is 0.
func optInt(label, v string, lo, hi int) (int, error) {
	if v == "" {
		return 0, nil
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < lo || n > hi {
		return 0, fmt.Errorf("%s: a number from %d to %d", label, lo, hi)
	}
	return n, nil
}

func yesNo(b bool) string {
	if b {
		return "yes"
	}
	return "no"
}

func numText(n int) string {
	if n == 0 {
		return ""
	}
	return strconv.Itoa(n)
}

func validDevice(label, dev string, required bool) error {
	if dev == "" && !required {
		return nil
	}
	if dev == "" || len(dev) > 15 || strings.ContainsAny(dev, "/ \t") {
		return fmt.Errorf("%s: 1-15 characters without spaces or slashes", label)
	}
	return nil
}

// listenerForm adds (i < 0) or edits listener i of type typ. Fields left
// empty keep their defaults; the type is fixed, so changing it is a delete
// and an add.
func (c *configEditor) listenerForm(title string, i int, typ string) {
	l := config.ListenerConfig{Type: typ}
	if i >= 0 {
		l = c.listeners[i]
	}
	chains := c.resolved().ChainNames()
	routeHint := "<chain> or <chain>/<hop>: " + strings.Join(chains, ", ")
	if len(chains) == 1 {
		routeHint = "default " + chains[0] + "; or <chain>/<hop>"
	}
	fields := []field{{"name", l.Name, "a lowercase DNS label, default " + typ}}
	switch typ {
	case config.ListenerTUN:
		fields = append(fields,
			field{"device", l.Device, "tun0"},
			field{"address", l.Address, "10.0.0.1/24"},
			field{"mtu", numText(l.MTU), "1500"})
	case config.ListenerBridge:
		var d config.DHCPConfig
		if l.DHCP != nil {
			d = *l.DHCP
		}
		dhcpHint := "first-last, e.g. 10.77.0.100-10.77.0.250; empty: no DHCP"
		if len(d.Reservations) > 0 {
			dhcpHint += fmt.Sprintf(" (%d reservations: E edits them)", len(d.Reservations))
		}
		fields = append(fields,
			field{"bridge device", l.Device, "e.g. br-kz"},
			field{"address", l.Address, "kudzu's address on the bridge, e.g. 10.77.0.1/24"},
			field{"create bridge", yesNo(l.Create), "yes: create it when missing"},
			field{"tun device", l.Tun, "auto: kzb-<bridge device>"},
			field{"tun mtu", numText(l.MTU), "1500"},
			field{"route table", numText(l.RouteTable), "auto: 7100, 7102, ..."},
			field{"dhcp range", d.Range, dhcpHint},
			field{"dhcp dns", strings.Join(d.DNS, ", "), "1.1.1.1"},
			field{"dhcp lease", durationText(d.Lease), "12h"},
			field{"dhcp mtu", numText(d.MTU), "the tun mtu"})
	default:
		fields = append(fields, field{"listen", l.Listen, listenerBind(config.ListenerConfig{Type: typ})})
	}
	fields = append(fields, field{"route", l.Route, routeHint}, field{"enabled", yesNo(l.IsEnabled()), "yes or no"})
	c.form = newForm(title, fields, func(vals []string) error {
		v := make(map[string]string, len(fields))
		for j, f := range fields {
			v[f.label] = vals[j]
		}
		nl := config.ListenerConfig{Type: typ, Name: v["name"]}
		name := cmp.Or(nl.Name, typ)
		if !config.NameRE.MatchString(name) {
			return fmt.Errorf("name: %q is not a lowercase DNS label", name)
		}
		for j, o := range c.listeners {
			if j != i && cmp.Or(o.Name, o.Type) == name {
				return fmt.Errorf("name: listener %q exists", name)
			}
		}
		var err error
		switch typ {
		case config.ListenerTUN:
			nl.Device, nl.Address = v["device"], v["address"]
			if err := validDevice("device", nl.Device, false); err != nil {
				return err
			}
			if nl.Address != "" {
				if _, _, err := net.ParseCIDR(nl.Address); err != nil {
					return fmt.Errorf("address: want a CIDR such as 10.0.0.1/24")
				}
			}
			if nl.MTU, err = optInt("mtu", v["mtu"], 576, 65535); err != nil {
				return err
			}
		case config.ListenerBridge:
			nl.Device, nl.Address, nl.Tun = v["bridge device"], v["address"], v["tun device"]
			if err := validDevice("bridge device", nl.Device, true); err != nil {
				return err
			}
			if err := validDevice("tun device", nl.Tun, false); err != nil {
				return err
			}
			if ip, _, err := net.ParseCIDR(nl.Address); err != nil || ip.To4() == nil {
				return fmt.Errorf("address: want an IPv4 CIDR such as 10.77.0.1/24")
			}
			if nl.Create, err = parseYesNo("create bridge", v["create bridge"], false); err != nil {
				return err
			}
			if nl.MTU, err = optInt("tun mtu", v["tun mtu"], 576, 65535); err != nil {
				return err
			}
			if nl.RouteTable, err = optInt("route table", v["route table"], 1, 32764); err != nil {
				return err
			}
			if r := v["dhcp range"]; r != "" {
				d := &config.DHCPConfig{Range: r, DNS: splitList(v["dhcp dns"])}
				if l.DHCP != nil {
					d.Reservations = l.DHCP.Reservations
				}
				for _, s := range d.DNS {
					if net.ParseIP(s) == nil {
						return fmt.Errorf("dhcp dns: %q is not an IP address", s)
					}
				}
				if s := v["dhcp lease"]; s != "" {
					if d.Lease, err = time.ParseDuration(s); err != nil || d.Lease < time.Minute {
						return errors.New("dhcp lease: a duration of at least 1m, e.g. 12h")
					}
				}
				if d.MTU, err = optInt("dhcp mtu", v["dhcp mtu"], 576, 65535); err != nil {
					return err
				}
				nl.DHCP = d
			}
			// The rest (dhcp range against the subnet, overlaps with other
			// listeners) is the config's own check.
			// Defaults fills in DHCP blocks, so it gets copies.
			check := c.resolved()
			for j, o := range append(slices.Clone(c.listeners), nl) {
				if j == i {
					continue
				}
				if o.DHCP != nil {
					d := *o.DHCP
					o.DHCP = &d
				}
				check.Listeners = append(check.Listeners, o)
			}
			check.Defaults()
			if err := check.Validate(); err != nil && strings.Contains(err.Error(), "listeners."+name+":") {
				_, msg, _ := strings.Cut(err.Error(), "listeners."+name+": ")
				return errors.New(msg)
			}
		default:
			nl.Listen = v["listen"]
			if nl.Listen != "" {
				if _, _, err := net.SplitHostPort(nl.Listen); err != nil {
					return fmt.Errorf("listen: want host:port: %w", err)
				}
			}
		}
		nl.Route = v["route"]
		if nl.Route != "" {
			if _, err := c.resolved().ParseRoute(nl.Route); err != nil {
				return fmt.Errorf("route: %w", err)
			}
		} else if len(chains) != 1 {
			return fmt.Errorf("route: required with several chains (%s)", strings.Join(chains, ", "))
		}
		on, err := parseYesNo("enabled", v["enabled"], true)
		if err != nil {
			return err
		}
		if !on {
			nl.Enabled = new(bool)
		}
		if i < 0 {
			c.listeners = append(c.listeners, nl)
			c.cur[paneListeners] = len(c.listeners) - 1
		} else {
			c.listeners[i] = nl
		}
		c.touch("listeners")
		return nil
	})
}

func (c *configEditor) diffView(m *Model) string {
	var b strings.Builder
	b.WriteString(" " + titleStyle.Render("write these changes to "+c.doc.Path+"?") + "\n\n")
	rows := max(m.innerH()-2, 1)
	for _, l := range c.diff[c.diffOff:min(c.diffOff+rows, len(c.diff))] {
		switch {
		case strings.HasPrefix(l, "+ "):
			l = addStyle.Render(l)
		case strings.HasPrefix(l, "- "):
			l = delStyle.Render(l)
		default:
			l = dimStyle.Render(l)
		}
		b.WriteString(" " + l + "\n")
	}
	return b.String()
}
