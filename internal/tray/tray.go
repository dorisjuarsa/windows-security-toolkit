package tray

// Callbacks connects System Tray actions to the running toolkit server.
type Callbacks struct {
	DashboardURL string
	OnQuit       func()
}

// Controller manages the native System Tray icon lifecycle.
type Controller interface {
	SetStatus(statusText string)
	Run() error
	Quit()
}
