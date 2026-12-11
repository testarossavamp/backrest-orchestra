package model

import "time"

type Server struct {
	ID                string    `json:"id"`
	ExternalID        string    `json:"external_id"`
	Name              string    `json:"name"`
	Environment       string    `json:"environment"`
	Tags              []string  `json:"tags"`
	UIURL             string    `json:"ui_url,omitempty"`
	Revoked           bool      `json:"revoked"`
	AgentVersion      string    `json:"agent_version"`
	BackrestVersion   string    `json:"backrest_version"`
	LastSeen          time.Time `json:"last_seen"`
	BackrestReachable bool      `json:"backrest_reachable"`
	CollectionError   string    `json:"collection_error,omitempty"`
	DesiredRevision   int64     `json:"desired_revision"`
	RenderedRevision  int64     `json:"rendered_revision"`
	AppliedRevision   int64     `json:"applied_revision"`
	ObservedRevision  int64     `json:"observed_revision"`
	ConfigStage       string    `json:"config_stage"`
	ConfigError       string    `json:"config_error,omitempty"`
}
type StoredServer struct {
	Server
	TokenHash string `json:"token_hash"`
}
type S3Profile struct {
	ID           string `json:"id"`
	Endpoint     string `json:"endpoint"`
	Bucket       string `json:"bucket"`
	Region       string `json:"region"`
	AccessKeyRef string `json:"access_key_ref"`
	SecretKeyRef string `json:"secret_key_ref"`
}
type Repository struct {
	ID          string `json:"id"`
	ServerID    string `json:"server_id"`
	ProfileID   string `json:"profile_id"`
	Prefix      string `json:"prefix"`
	PasswordRef string `json:"password_ref"`
}
type Plan struct {
	ID           string   `json:"id"`
	RepositoryID string   `json:"repository_id"`
	Paths        []string `json:"paths"`
	Excludes     []string `json:"excludes"`
	Cron         string   `json:"cron"`
	Timezone     string   `json:"timezone"`
	KeepLast     int      `json:"keep_last"`
	GraceMinutes int      `json:"grace_minutes"`
}
type Assignment struct {
	ServerID string   `json:"server_id"`
	PlanIDs  []string `json:"plan_ids"`
}
type Desired struct {
	Revision     int64        `json:"revision"`
	Plans        []Plan       `json:"plans"`
	Repositories []Repository `json:"repositories"`
	Profiles     []S3Profile  `json:"profiles"`
}
type Report struct {
	Revision int64     `json:"revision"`
	Stage    string    `json:"stage"`
	Error    string    `json:"error,omitempty"`
	At       time.Time `json:"at"`
}
type Revision struct {
	ServerID string    `json:"server_id"`
	Desired  Desired   `json:"desired"`
	Created  time.Time `json:"created"`
	Actor    string    `json:"actor"`
	Reports  []Report  `json:"reports"`
}
type Operation struct {
	ID       string    `json:"id"`
	ServerID string    `json:"server_id"`
	PlanID   string    `json:"plan_id"`
	Started  time.Time `json:"started"`
	Finished time.Time `json:"finished"`
	Status   string    `json:"status"`
}
type Bootstrap struct {
	Hash       string    `json:"hash"`
	ExternalID string    `json:"external_id"`
	Expires    time.Time `json:"expires"`
	Used       bool      `json:"used"`
}
type Audit struct {
	At     time.Time `json:"at"`
	Actor  string    `json:"actor"`
	Action string    `json:"action"`
	Target string    `json:"target"`
}
type State struct {
	Secrets      map[string]string       `json:"secrets,omitempty"`
	Servers      map[string]StoredServer `json:"servers"`
	Profiles     map[string]S3Profile    `json:"profiles"`
	Repositories map[string]Repository   `json:"repositories"`
	Plans        map[string]Plan         `json:"plans"`
	Assignments  map[string]Assignment   `json:"assignments"`
	Revisions    map[string][]Revision   `json:"revisions"`
	Operations   map[string]Operation    `json:"operations"`
	Bootstrap    map[string]Bootstrap    `json:"bootstrap"`
	Audit        []Audit                 `json:"audit"`
}

func NewState() State {
	return State{Servers: map[string]StoredServer{}, Profiles: map[string]S3Profile{}, Repositories: map[string]Repository{}, Plans: map[string]Plan{}, Assignments: map[string]Assignment{}, Revisions: map[string][]Revision{}, Operations: map[string]Operation{}, Bootstrap: map[string]Bootstrap{}, Audit: []Audit{}}
}
