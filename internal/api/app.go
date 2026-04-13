package api

import (
	"biubo-waf/internal/api/handlers"
	"biubo-waf/internal/api/middleware"
	"biubo-waf/internal/config"
	"biubo-waf/internal/core/engine"
	"biubo-waf/internal/core/session"
	"biubo-waf/internal/storage"
	"biubo-waf/internal/websocket"
	"net/http"
)

type App struct {
	mux *http.ServeMux
}

func CreateApp() *App {
	app := &App{
		mux: http.NewServeMux(),
	}

	app.registerRoutes()

	engine.StartCacheGC()
	session.StartSessionGC()

	_ = storage.GetProxyDB("default")

	return app
}

func (app *App) registerRoutes() {
	app.mux.HandleFunc("/", handlers.IndexPageHandler)

	app.mux.HandleFunc("/proxy", handlers.ProxyHandler)

	app.mux.HandleFunc("/biubo-cgi/", handlers.InternalHandler)
	app.mux.HandleFunc("/info/", handlers.InfoHandler)

	dashboardPath := config.Settings.Dashboard.Path
	if dashboardPath == "" {
		dashboardPath = "/dashboard"
	}
	app.mux.HandleFunc(dashboardPath+"/stats", handlers.GetStatsHandler)
	app.mux.HandleFunc(dashboardPath+"/logs", handlers.GetLogsHandler)
	app.mux.HandleFunc(dashboardPath, handlers.DashboardPageHandler)

	app.mux.HandleFunc("/init/", handlers.InitHandler)
	app.mux.HandleFunc("/init", handlers.InitPageHandler)
	app.mux.HandleFunc("/settings", handlers.SettingsPageHandler)

	app.mux.HandleFunc("/totp", handlers.TOTPStatusHandler)
	app.mux.HandleFunc("/api/auth/setup", handlers.TOTPSetupHandler)
	app.mux.HandleFunc("/api/auth/verify", handlers.TOTPVerifyHandler)
	app.mux.HandleFunc("/api/auth/disable", handlers.TOTPDisableHandler)

	app.mux.HandleFunc("/health", handlers.HealthCheckHandler)
	app.mux.HandleFunc("/config", handlers.GetConfigHandler)

	app.mux.HandleFunc("/rrweb/", handlers.RRwebHandler)
	app.mux.HandleFunc("/rrweb/update", handlers.RRwebUpdateHandler)

	app.mux.HandleFunc("/error", handlers.ErrorPageHandler)

	app.mux.HandleFunc("/ws", func(w http.ResponseWriter, r *http.Request) {
		websocket.ServeWS(w, r)
	})
}

func (app *App) Handler() http.Handler {
	return middleware.CORS(middleware.Logger(app.mux))
}

func (app *App) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	app.Handler().ServeHTTP(w, r)
}

func StartServer(addr string) error {
	app := CreateApp()
	return http.ListenAndServe(addr, app.Handler())
}

func StartServerWithCert(addr, certFile, keyFile string) error {
	app := CreateApp()
	return http.ListenAndServeTLS(addr, certFile, keyFile, app.Handler())
}
