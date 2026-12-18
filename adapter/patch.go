package adapter

type UrlTestCheck func(url string, name string, delay uint16, err error)

var UrlTestHook UrlTestCheck
