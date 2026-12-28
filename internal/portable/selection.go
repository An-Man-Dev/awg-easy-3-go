package portable

// Unlisted objects and settings are kept. Mapping an account does not modify it.
type AccountChoice struct {
	ID       string `json:"id"`
	Action   string `json:"action"`
	TargetID string `json:"targetId,omitempty"`
	Login    string `json:"login,omitempty"`
	Password bool   `json:"password"`
	TOTP     bool   `json:"totp"`
}
type DeviceChoice struct {
	ID       string `json:"id"`
	Action   string `json:"action"`
	TargetID string `json:"targetId,omitempty"`
	Slot     int    `json:"slot,omitempty"`
}
type Selection struct {
	Settings             []string        `json:"settings"`
	Accounts             []AccountChoice `json:"accounts"`
	Devices              []DeviceChoice  `json:"devices"`
	ClientKeys           bool            `json:"clientKeys"`
	DropIncompatibleKeys bool            `json:"dropIncompatibleKeys"`
	AcceptDisruption     bool            `json:"acceptDisruption"`
}
type MergePlan struct {
	Changes  []string `json:"changes"`
	Warnings []string `json:"warnings"`
}

// mergeState is local to one preview. The phases share only the resulting
// snapshot, its account mapping and the human-readable plan; no writes occur.
type mergeState struct {
	current, incoming Snapshot
	selection         Selection
	out               Snapshot
	plan              MergePlan
	selectedSettings  map[string]bool
	accountIndices    map[string]int
	accountMapping    map[string]string
}

func Merge(current, incoming Snapshot, selection Selection) (Snapshot, MergePlan, error) {
	m := mergeState{current: current, incoming: incoming, selection: selection,
		plan: MergePlan{Changes: []string{}, Warnings: []string{}}}
	if err := current.Validate(); err != nil {
		return Snapshot{}, m.plan, invalidArchive("Current configuration is invalid")
	}
	if err := incoming.Validate(); err != nil {
		return Snapshot{}, m.plan, invalidArchive("Incoming configuration is invalid")
	}
	m.out = current
	m.out.Accounts = append([]Account{}, current.Accounts...)
	m.out.State = current.State.Clone()
	m.out.ClientKeysIncluded = true
	if err := m.mergeSettings(); err != nil {
		return Snapshot{}, m.plan, err
	}
	if err := m.mergeAccounts(); err != nil {
		return Snapshot{}, m.plan, err
	}
	if err := m.mergeDevices(); err != nil {
		return Snapshot{}, m.plan, err
	}
	if err := m.validateResult(); err != nil {
		return Snapshot{}, m.plan, err
	}
	return m.out, m.plan, nil
}
