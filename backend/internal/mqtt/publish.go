package mqtt

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"log"
	"net/url"
	"strings"
	"time"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/hostmetrics"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/network"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/roles"
	paho "github.com/eclipse/paho.mqtt.golang"
)

const operationTimeout = 5 * time.Second

type routerStatus struct {
	SampledAt time.Time `json:"sampled_at"`
	Uptime    *uint64   `json:"uptime_seconds"`
	WAN       *bool     `json:"wan_carrier"`
	LAN       *bool     `json:"lan_carrier"`
	RAMUsed   *uint64   `json:"ram_used_bytes"`
	CPUTemp   *float64  `json:"cpu_temperature_c"`
}

func sampleStatus() routerStatus {
	status := routerStatus{SampledAt: time.Now().UTC(), CPUTemp: hostmetrics.CPUTemperature()}
	if value := hostmetrics.UptimeSeconds(); value != nil {
		uptime := uint64(*value)
		status.Uptime = &uptime
	}
	if memory := hostmetrics.Memory(); memory != nil {
		status.RAMUsed = &memory.Used
	}
	links, _ := network.ReadInterfaces()
	for _, link := range links {
		switch link.Name {
		case roles.Active().WAN:
			status.WAN = link.Carrier
		case roles.Active().LAN:
			status.LAN = link.Carrier
		}
	}
	return status
}

// Run connects and samples in the same loop. A new session publishes a fresh
// sample before marking the router online, so outages never replay old data.
func Run(ctx context.Context, config Config, credentials Credentials) {
	run(ctx, config, credentials, nil, func(string) {})
}

func run(ctx context.Context, config Config, credentials Credentials, tlsConfig *tls.Config, report func(string)) {
	delay := 2 * time.Second
	for ctx.Err() == nil {
		published := runSession(ctx, config, credentials, tlsConfig, report)
		if ctx.Err() != nil {
			return
		}
		if published {
			delay = 2 * time.Second
		}
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
		delay = min(delay*2, 30*time.Second)
	}
}

func options(config Config, credentials Credentials, tlsConfig *tls.Config) *paho.ClientOptions {
	if tlsConfig == nil {
		u, _ := url.Parse(config.Broker)
		tlsConfig = &tls.Config{MinVersion: tls.VersionTLS12, ServerName: u.Hostname()}
	}
	broker := strings.Replace(config.Broker, "mqtt://", "tcp://", 1)
	broker = strings.Replace(broker, "mqtts://", "ssl://", 1)
	return paho.NewClientOptions().AddBroker(broker).
		SetClientID(config.ClientID).SetProtocolVersion(4).SetCleanSession(true).
		SetUsername(credentials.username).SetPassword(credentials.password).
		SetTLSConfig(tlsConfig).
		SetConnectTimeout(operationTimeout).SetWriteTimeout(operationTimeout).
		SetKeepAlive(15 * time.Second).SetPingTimeout(operationTimeout).
		SetAutoReconnect(false).SetConnectRetry(false)
}

func runSession(ctx context.Context, config Config, credentials Credentials, tlsConfig *tls.Config, report func(string)) bool {
	availability := config.TopicPrefix + "/availability"
	statusTopic := config.TopicPrefix + "/status"
	lost := make(chan struct{}, 1)
	report("connecting")
	opts := options(config, credentials, tlsConfig).
		SetWill(availability, "offline", 1, true).
		SetConnectionLostHandler(func(paho.Client, error) {
			select {
			case lost <- struct{}{}:
			default:
			}
		})
	if tlsConfig != nil {
		opts.SetCustomOpenConnectionFn(open(ctx))
	}
	client := paho.NewClient(opts)
	if err := await(ctx, client.Connect()); err != nil {
		client.Disconnect(0)
		if ctx.Err() == nil {
			report("connection_failed")
			log.Print("MQTT connection failed. Retrying.")
		}
		return false
	}
	defer func() {
		if client.IsConnectionOpen() {
			stop, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			_ = await(stop, client.Publish(availability, 1, true, "offline"))
		}
		client.Disconnect(200)
	}()
	for _, message := range discoveryMessages(config) {
		payload, err := json.Marshal(message.payload)
		if err != nil || await(ctx, client.Publish(message.topic, 1, true, payload)) != nil {
			report("discovery_failed")
			log.Print("MQTT discovery publish failed. Retrying.")
			return false
		}
	}
	publish := func() bool {
		payload, err := json.Marshal(sampleStatus())
		return err == nil && await(ctx, client.Publish(statusTopic, 1, true, payload)) == nil
	}
	if !publish() || await(ctx, client.Publish(availability, 1, true, "online")) != nil {
		report("publish_failed")
		log.Print("MQTT initial status publish failed. Retrying.")
		return false
	}
	report("online")
	log.Print("MQTT connected and published current status.")
	ticker := time.NewTicker(time.Duration(config.IntervalSeconds) * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return true
		case <-lost:
			report("disconnected")
			log.Print("MQTT connection lost. Retrying.")
			return true
		case <-ticker.C:
			if !publish() {
				report("publish_failed")
				log.Print("MQTT status publish failed. Retrying.")
				return true
			}
			report("online")
		}
	}
}

func await(ctx context.Context, token paho.Token) error {
	timer := time.NewTimer(operationTimeout + time.Second)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return errors.New("MQTT operation timed out")
	case <-token.Done():
		return token.Error()
	}
}
