package dialer

import "errors"

// Mark the error at the actual IPv6 socket, after DNS and IP4P translation.
// Preserve the original error text and errno for logging and callers.
type ipv6NoRouteError struct{ error }

func (e ipv6NoRouteError) Unwrap() error { return e.error }

func markRouteError(err error) error {
	if err != nil && allCauses(err, func(cause error) bool {
		return cause == hostUnreachable || cause == networkUnreachable
	}) {
		return ipv6NoRouteError{err}
	}
	return err
}

// IsIPv6NoRoute reports whether every address attempted by the dialer failed
// with a marked route error. A timeout or a failing IPv4 candidate still retries.
func IsIPv6NoRoute(err error) bool {
	return allCauses(err, func(cause error) bool {
		_, marked := cause.(ipv6NoRouteError)
		return marked
	})
}

func allCauses(err error, match func(error) bool) bool {
	if err == nil {
		return false
	}
	if match(err) {
		return true
	}
	if joined, ok := err.(interface{ Unwrap() []error }); ok {
		causes := joined.Unwrap()
		for _, cause := range causes {
			if !allCauses(cause, match) {
				return false
			}
		}
		return len(causes) > 0
	}
	return allCauses(errors.Unwrap(err), match)
}
