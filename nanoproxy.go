package main

import (
	"errors"
	"net"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/caarlos0/env/v10"
	"github.com/rs/zerolog"
	"github.com/ryanbekhen/nanoproxy/pkg/config"
	"github.com/ryanbekhen/nanoproxy/pkg/credential"
	"github.com/ryanbekhen/nanoproxy/pkg/httpproxy"
	"github.com/ryanbekhen/nanoproxy/pkg/resolver"
	"github.com/ryanbekhen/nanoproxy/pkg/socks5"
	"github.com/ryanbekhen/nanoproxy/pkg/tor"

	_ "time/tzdata"
)

func main() {
	cfg := &config.Config{}
	logger := zerolog.New(zerolog.ConsoleWriter{Out: os.Stdout, TimeFormat: time.RFC3339}).With().Timestamp().Logger()

	if err := env.Parse(cfg); err != nil {
		logger.Fatal().Msg(err.Error())
	}

	loc, _ := time.LoadLocation(cfg.Timezone)
	if loc != nil {
		time.Local = loc
	}

	var credentials credential.Store
	if len(cfg.Credentials) > 0 {
		credentials = credential.NewStaticCredentialStore()
		for _, cred := range cfg.Credentials {
			credArr := strings.Split(cred, ":")
			if len(credArr) != 2 {
				logger.Fatal().Msgf("Invalid credential: %s", cred)
			}

			logger.Info().Msgf("Found user: %s", credArr[0])

			credentials.Add(credArr[0], credArr[1])
		}
	}

	dnsResolver := &resolver.DNSResolver{}

	httpConfig := httpproxy.Config{
		Credentials:       credentials,
		Logger:            &logger,
		DestConnTimeout:   cfg.DestTimeout,
		ClientConnTimeout: cfg.ClientTimeout,
		Dial:              net.Dial,
		Resolver:          dnsResolver,
		AllowedIPs:        cfg.AllowedIPs,
		BlockedIPs:        cfg.BlockedIPs,
	}

	httpServer := httpproxy.New(&httpConfig)

	socks5Config := socks5.Config{
		Logger:            &logger,
		DestConnTimeout:   cfg.DestTimeout,
		ClientConnTimeout: cfg.ClientTimeout,
		Resolver:          dnsResolver,
		AllowedIPs:        cfg.AllowedIPs,
		BlockedIPs:        cfg.BlockedIPs,
	}

	if cfg.TorEnabled {
		torDialer := &tor.DefaultDialer{}
		socks5Config.Dial = torDialer.Dial
		httpConfig.Dial = torDialer.Dial
		logger.Info().Msg("Tor mode enabled")

		torController := tor.NewTorController(torDialer)
		ch := make(chan bool)
		go tor.SwitcherIdentity(&logger, torController, cfg.TorIdentityInterval, ch)

		go func() {
			<-ch
			logger.Fatal().Msg("Tor identity switcher stopped")
		}()
	}

	if len(cfg.Credentials) > 0 {
		authenticator := &socks5.UserPassAuthenticator{
			Credentials: credentials,
		}
		socks5Config.Authentication = append(socks5Config.Authentication, authenticator)
	}

	sock5Server := socks5.New(&socks5Config)

	destAllowed, err := credential.ParseCIDRs(cfg.AllowedDestIPs)
	if err != nil {
		logger.Fatal().Msgf("Invalid ALLOWED_DEST_IPS: %v", err)
	}
	destBlocked, err := credential.ParseCIDRs(cfg.BlockedDestIPs)
	if err != nil {
		logger.Fatal().Msgf("Invalid BLOCKED_DEST_IPS: %v", err)
	}

	if len(destAllowed) > 0 || len(destBlocked) > 0 {
		filteredDial := credential.NewFilteredDialer(net.Dial, destAllowed, destBlocked, &logger)
		httpConfig.Dial = filteredDial
		socks5Config.Dial = filteredDial
	}

	go func() {
		logger.Info().Msgf("Starting HTTP proxy server on %s://%s", cfg.Network, cfg.ADDRHttp)

		server := &http.Server{
			Addr:         cfg.ADDRHttp,
			Handler:      httpServer,
			ReadTimeout:  15 * time.Second,
			WriteTimeout: 15 * time.Second,
			IdleTimeout:  60 * time.Second,
		}

		if err := server.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			logger.Fatal().Msg(err.Error())
		}
	}()

	go func() {
		logger.Info().Msgf("Starting SOCKS5 server on %s://%s", cfg.Network, cfg.ADDR)
		if err := sock5Server.ListenAndServe(cfg.Network, cfg.ADDR); err != nil {
			logger.Fatal().Msg(err.Error())
		}
	}()

	select {}
}
