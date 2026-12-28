package portable

import "fmt"

// ValidationError contains a message about archive input or selection. System
// and cryptographic primitive failures are not converted to this type.
type ValidationError struct{ message string }

func (e *ValidationError) Error() string { return e.message }
func invalidArchive(format string, args ...any) error {
	return &ValidationError{message: fmt.Sprintf(format, args...)}
}
