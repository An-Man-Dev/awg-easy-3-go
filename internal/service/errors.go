package service

// FailureKind describes an expected application failure without coupling the
// service to HTTP. Unexpected storage/OS errors remain ordinary errors.
type FailureKind uint8

const (
	InvalidInput FailureKind = iota + 1
	NotFound
	Unavailable
	Conflict
)

// Failure carries an intentionally public message. Never construct one from
// arbitrary database, command output or credential errors.
type Failure struct {
	Kind    FailureKind
	Message string
}

func (e *Failure) Error() string { return e.Message }

func invalid(err error) error {
	if err == nil {
		return nil
	}
	return &Failure{Kind: InvalidInput, Message: err.Error()}
}

func invalidMessage(message string) error { return &Failure{Kind: InvalidInput, Message: message} }
func unavailable(message string) error    { return &Failure{Kind: Unavailable, Message: message} }
func notFound(message string) error       { return &Failure{Kind: NotFound, Message: message} }
