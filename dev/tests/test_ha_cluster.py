#!/usr/bin/env python3
"""
TrapNinja Test Suite - HA Cluster Tests

Tests for trapninja.ha.cluster module - main HA cluster implementation.

Author: TrapNinja Team
"""

import time
import socket
import threading
import pytest
from unittest.mock import patch, MagicMock, PropertyMock


class TestHAClusterInit:
    """Tests for HACluster initialization."""

    def test_initialization(self):
        """Test HACluster initialization."""
        from trapninja.ha.cluster import HACluster
        from trapninja.ha.config import HAConfig
        from trapninja.ha.state import HAState
        
        config = HAConfig(enabled=True, mode="primary", priority=150)
        callback = MagicMock()
        
        cluster = HACluster(config, callback)
        
        assert cluster.config == config
        assert cluster.instance_id is not None
        assert len(cluster.instance_id) == 36  # UUID format
        assert cluster.current_state == HAState.INITIALIZING
        assert cluster.is_forwarding is False

    def test_initialization_with_config_dir(self):
        """Test initialization with config_dir enables sync."""
        from trapninja.ha.cluster import HACluster, CONFIG_SYNC_AVAILABLE
        from trapninja.ha.config import HAConfig
        
        config = HAConfig(enabled=True)
        callback = MagicMock()
        
        cluster = HACluster(config, callback, config_dir="/tmp/test")
        
        # Config sync may or may not be available depending on imports
        if CONFIG_SYNC_AVAILABLE:
            assert cluster.config_sync is not None
        else:
            assert cluster.config_sync is None

    def test_current_state_property(self):
        """Test current_state property."""
        from trapninja.ha.cluster import HACluster
        from trapninja.ha.config import HAConfig
        from trapninja.ha.state import HAState
        
        config = HAConfig()
        callback = MagicMock()
        
        cluster = HACluster(config, callback)
        
        assert cluster.current_state == HAState.INITIALIZING


class TestHAClusterStandalone:
    """Tests for HACluster standalone mode."""

    def test_start_disabled_goes_standalone(self):
        """Test starting with HA disabled goes to STANDALONE."""
        from trapninja.ha.cluster import HACluster
        from trapninja.ha.config import HAConfig
        from trapninja.ha.state import HAState
        
        config = HAConfig(enabled=False)
        callback = MagicMock()
        
        cluster = HACluster(config, callback)
        result = cluster.start()
        
        assert result is True
        assert cluster.current_state == HAState.STANDALONE
        assert cluster.is_forwarding is True
        
        cluster.stop()

    def test_standalone_enables_forwarding(self):
        """Test STANDALONE mode enables forwarding."""
        from trapninja.ha.cluster import HACluster
        from trapninja.ha.config import HAConfig
        
        config = HAConfig(enabled=False)
        callback = MagicMock()
        
        cluster = HACluster(config, callback)
        cluster.start()
        
        assert cluster.is_forwarding is True
        callback.assert_called_with(True)
        
        cluster.stop()


class TestHAClusterStatus:
    """Tests for HACluster get_status method."""

    def test_get_status_returns_dict(self):
        """Test get_status returns dictionary."""
        from trapninja.ha.cluster import HACluster
        from trapninja.ha.config import HAConfig
        
        config = HAConfig(enabled=False)
        callback = MagicMock()
        
        cluster = HACluster(config, callback)
        
        status = cluster.get_status()
        
        assert isinstance(status, dict)
        assert 'instance_id' in status
        assert 'state' in status
        assert 'is_forwarding' in status

    def test_get_status_contains_peer_info(self):
        """Test get_status contains peer information."""
        from trapninja.ha.cluster import HACluster
        from trapninja.ha.config import HAConfig
        
        config = HAConfig(enabled=True)
        callback = MagicMock()
        
        cluster = HACluster(config, callback)
        
        status = cluster.get_status()
        
        assert 'peer_connected' in status
        assert 'peer_state' in status
        assert 'peer_priority' in status

    def test_get_status_contains_config_info(self):
        """Test get_status contains config information."""
        from trapninja.ha.cluster import HACluster
        from trapninja.ha.config import HAConfig
        
        config = HAConfig(enabled=True, priority=150)
        callback = MagicMock()
        
        cluster = HACluster(config, callback)
        
        status = cluster.get_status()
        
        assert status['priority'] == 150
        assert 'enabled' in status


class TestHAClusterNotifyTrap:
    """Tests for HACluster notify_trap_processed method."""

    def test_notify_trap_updates_time(self):
        """Test notify_trap_processed updates last_trap_time."""
        from trapninja.ha.cluster import HACluster
        from trapninja.ha.config import HAConfig
        
        config = HAConfig()
        callback = MagicMock()
        
        cluster = HACluster(config, callback)
        
        assert cluster.last_trap_time is None
        
        cluster.notify_trap_processed()
        
        assert cluster.last_trap_time is not None
        assert time.time() - cluster.last_trap_time < 1.0


class TestHAClusterPromotion:
    """Tests for HACluster promotion and demotion."""

    def test_promote_when_already_primary(self):
        """Test promote returns True when already PRIMARY."""
        from trapninja.ha.cluster import HACluster
        from trapninja.ha.config import HAConfig
        from trapninja.ha.state import HAState
        
        config = HAConfig(enabled=False)
        callback = MagicMock()
        
        cluster = HACluster(config, callback)
        cluster.start()  # Goes STANDALONE
        cluster.state_manager.transition_to(HAState.PRIMARY, force=True)
        
        result = cluster.promote_to_primary()
        
        assert result is True
        
        cluster.stop()

    def test_promote_sets_manual_override(self):
        """Test promote sets manual_override flag."""
        from trapninja.ha.cluster import HACluster
        from trapninja.ha.config import HAConfig
        from trapninja.ha.state import HAState
        
        config = HAConfig(enabled=False)
        callback = MagicMock()
        
        cluster = HACluster(config, callback)
        cluster.state_manager.transition_to(HAState.SECONDARY, force=True)
        
        cluster.promote_to_primary()
        
        assert cluster.manual_override is True
        
        cluster.stop()

    def test_demote_when_already_secondary(self):
        """Test demote returns True when already SECONDARY."""
        from trapninja.ha.cluster import HACluster
        from trapninja.ha.config import HAConfig
        from trapninja.ha.state import HAState
        
        config = HAConfig()
        callback = MagicMock()
        
        cluster = HACluster(config, callback)
        cluster.state_manager.transition_to(HAState.SECONDARY, force=True)
        
        result = cluster.demote_to_secondary()
        
        assert result is True

    def test_demote_from_primary(self):
        """Test demote from PRIMARY goes to SECONDARY."""
        from trapninja.ha.cluster import HACluster
        from trapninja.ha.config import HAConfig
        from trapninja.ha.state import HAState
        
        config = HAConfig(enabled=False)
        callback = MagicMock()
        
        cluster = HACluster(config, callback)
        cluster.start()
        cluster.state_manager.transition_to(HAState.PRIMARY, force=True)
        cluster.is_forwarding = True
        
        result = cluster.demote_to_secondary()
        
        assert result is True
        assert cluster.current_state == HAState.SECONDARY
        
        cluster.stop()


class TestHAClusterStateTransitions:
    """Tests for HACluster state transitions."""

    def test_set_state_enables_forwarding_for_primary(self):
        """Test transitioning to PRIMARY enables forwarding."""
        from trapninja.ha.cluster import HACluster
        from trapninja.ha.config import HAConfig
        from trapninja.ha.state import HAState
        
        config = HAConfig()
        callback = MagicMock()
        
        cluster = HACluster(config, callback)
        cluster._set_state(HAState.PRIMARY)
        
        assert cluster.is_forwarding is True
        callback.assert_called_with(True)

    def test_set_state_disables_forwarding_for_secondary(self):
        """Test transitioning to SECONDARY disables forwarding."""
        from trapninja.ha.cluster import HACluster
        from trapninja.ha.config import HAConfig
        from trapninja.ha.state import HAState
        
        config = HAConfig()
        callback = MagicMock()
        
        cluster = HACluster(config, callback)
        cluster.is_forwarding = True
        cluster._set_state(HAState.SECONDARY)
        
        assert cluster.is_forwarding is False
        callback.assert_called_with(False)


class TestHAClusterPeerTracking:
    """Tests for HACluster peer tracking."""

    def test_update_peer_info(self):
        """Test _update_peer_info updates peer state."""
        from trapninja.ha.cluster import HACluster
        from trapninja.ha.config import HAConfig
        from trapninja.ha.state import HAState
        from trapninja.ha.messages import HAMessage, HAMessageType
        
        config = HAConfig()
        callback = MagicMock()
        
        cluster = HACluster(config, callback)
        
        msg = HAMessage(
            msg_type=HAMessageType.HEARTBEAT,
            sender_id="peer-123",
            timestamp=time.time(),
            sequence=1,
            state=HAState.PRIMARY,
            priority=200,
            uptime=1000.0
        )
        
        cluster._update_peer_info(msg)
        
        assert cluster.peer_state == HAState.PRIMARY
        assert cluster.peer_priority == 200
        assert cluster.peer_uptime == 1000.0
        assert cluster.peer_last_seen is not None


class TestHAClusterStop:
    """Tests for HACluster stop method."""

    def test_stop_sets_event(self):
        """Test stop sets stop_event."""
        from trapninja.ha.cluster import HACluster
        from trapninja.ha.config import HAConfig
        
        config = HAConfig(enabled=False)
        callback = MagicMock()
        
        cluster = HACluster(config, callback)
        cluster.start()
        
        cluster.stop()
        
        assert cluster.stop_event.is_set()

    def test_stop_disables_forwarding(self):
        """Test stop disables forwarding."""
        from trapninja.ha.cluster import HACluster
        from trapninja.ha.config import HAConfig
        
        config = HAConfig(enabled=False)
        callback = MagicMock()
        
        cluster = HACluster(config, callback)
        cluster.start()
        
        assert cluster.is_forwarding is True
        
        cluster.stop()
        
        assert cluster.is_forwarding is False


class TestHAClusterConfigSync:
    """Tests for HACluster config sync integration."""

    def test_sync_config_not_available(self):
        """Test sync_config when config_sync is None."""
        from trapninja.ha.cluster import HACluster
        from trapninja.ha.config import HAConfig
        
        config = HAConfig()
        callback = MagicMock()
        
        cluster = HACluster(config, callback)
        cluster.config_sync = None
        
        result = cluster.sync_config()
        
        assert result['success'] is False
        assert 'not available' in result['message']

    def test_sync_config_as_primary_pushes(self):
        """Test sync_config as PRIMARY pushes configs."""
        from trapninja.ha.cluster import HACluster
        from trapninja.ha.config import HAConfig
        from trapninja.ha.state import HAState
        
        config = HAConfig()
        callback = MagicMock()
        
        cluster = HACluster(config, callback)
        cluster.state_manager.transition_to(HAState.PRIMARY, force=True)
        
        mock_sync = MagicMock()
        mock_sync.push_configs.return_value = True
        cluster.config_sync = mock_sync
        
        result = cluster.sync_config()
        
        mock_sync.push_configs.assert_called_once()
        assert result['direction'] == 'push'

    def test_sync_config_as_secondary_pulls(self):
        """Test sync_config as SECONDARY pulls configs."""
        from trapninja.ha.cluster import HACluster
        from trapninja.ha.config import HAConfig
        from trapninja.ha.state import HAState
        
        config = HAConfig()
        callback = MagicMock()
        
        cluster = HACluster(config, callback)
        cluster.state_manager.transition_to(HAState.SECONDARY, force=True)
        
        mock_sync = MagicMock()
        mock_sync.pull_configs.return_value = True
        cluster.config_sync = mock_sync
        
        result = cluster.sync_config()
        
        mock_sync.pull_configs.assert_called_once()
        assert result['direction'] == 'pull'


class TestHAClusterMessageAuthentication:
    """Tests for authentication at the HA connection boundary."""

    def test_bounds_tls_handshake_before_wrapping_connection(self):
        """A peer cannot hold an HA handler indefinitely during TLS setup."""
        from trapninja.ha.cluster import HACluster
        from trapninja.ha.config import HAConfig

        cluster = HACluster(HAConfig(), MagicMock())
        raw_socket = MagicMock()
        tls_socket = MagicMock()
        events = []
        raw_socket.settimeout.side_effect = lambda timeout: events.append(
            ("timeout", timeout)
        )
        cluster.server_tls_context = MagicMock()
        cluster.server_tls_context.wrap_socket.side_effect = (
            lambda conn, server_side: events.append(("wrap", server_side))
            or tls_socket
        )

        with patch(
            "trapninja.ha.cluster.receive_frame",
            side_effect=socket.timeout,
        ):
            cluster._handle_connection(raw_socket, ("local", 0))

        assert events == [("timeout", 5.0), ("wrap", True)]

    @pytest.mark.parametrize("tls_enabled", [True, False])
    def test_rejects_forged_native_message_before_dispatch(self, tls_enabled):
        """A valid public checksum cannot authorize a forged peer message."""
        from trapninja.ha.cluster import HACluster
        from trapninja.ha.config import HAConfig
        from trapninja.ha.messages import HAMessageType, MessageFactory
        from trapninja.ha.state import HAState
        from trapninja.ha.transport import send_frame
        from fixtures.secrets import new_test_secret

        cluster = HACluster(
            HAConfig(shared_secret=new_test_secret(), tls_enabled=tls_enabled),
            MagicMock(),
        )
        cluster.server_tls_context = MagicMock()
        cluster.server_tls_context.wrap_socket.side_effect = (
            lambda conn, server_side: conn
        )
        cluster._process_message = MagicMock()
        forged = MessageFactory(
            "peer-instance",
            priority=100,
            shared_secret=new_test_secret(),
        ).create(HAMessageType.CLAIM_PRIMARY, HAState.PRIMARY)

        client_sock, server_sock = socket.socketpair()
        send_frame(client_sock, forged.to_bytes())
        try:
            cluster._handle_connection(server_sock, ("local", 0))
            cluster._process_message.assert_not_called()
        finally:
            client_sock.close()
            server_sock.close()

    @pytest.mark.parametrize("tls_enabled", [True, False])
    def test_rejects_unauthenticated_json_config_request(self, tls_enabled):
        """Config-sync JSON cannot reach handlers without a valid HMAC."""
        import json
        from trapninja.ha.cluster import HACluster
        from trapninja.ha.config import HAConfig
        from trapninja.ha.transport import send_frame
        from fixtures.secrets import new_test_secret

        cluster = HACluster(
            HAConfig(shared_secret=new_test_secret(), tls_enabled=tls_enabled),
            MagicMock(),
        )
        cluster.server_tls_context = MagicMock()
        cluster.server_tls_context.wrap_socket.side_effect = (
            lambda conn, server_side: conn
        )
        cluster._handle_config_request_json = MagicMock()

        client_sock, server_sock = socket.socketpair()
        send_frame(
            client_sock,
            json.dumps({
                "type": "config_request",
                "sender": "untrusted",
                "sequence": 1,
            }).encode(),
        )
        try:
            cluster._handle_connection(server_sock, ("local", 0))
            cluster._handle_config_request_json.assert_not_called()
        finally:
            client_sock.close()
            server_sock.close()

    def test_enabled_ha_fails_before_listener_without_transport_credentials(self):
        """Invalid secure transport settings prevent any HA listener startup."""
        from trapninja.ha.cluster import HACluster
        from trapninja.ha.config import HAConfig

        cluster = HACluster(HAConfig(enabled=True), MagicMock())

        assert cluster.start() is False
        assert cluster.listen_socket is None

    def test_plaintext_start_does_not_load_certificates(self, caplog):
        """Explicit plaintext mode warns and configures sync without changing roles."""
        from trapninja.ha.cluster import HACluster
        from trapninja.ha.config import HAConfig
        from fixtures.secrets import new_test_secret

        cluster = HACluster(
            HAConfig(
                enabled=True, tls_enabled=False, shared_secret=new_test_secret(),
                startup_peer_check=False,
            ),
            MagicMock(),
        )
        cluster.config_sync = MagicMock()
        with patch("trapninja.ha.cluster.create_tls_contexts") as create_tls, \
                patch.object(cluster, "_start_listener", return_value=True), \
                patch.object(cluster, "_start_heartbeat"):
            assert cluster.start() is True
        create_tls.assert_not_called()
        assert cluster.config_sync.configure_transport.call_args.kwargs == {
            "tls_enabled": False,
        }
        assert "HA TLS is disabled" in caplog.text

    def test_plaintext_native_message_is_authenticated_and_replay_checked(self):
        """Disabling TLS still dispatches a signed message only once."""
        from trapninja.ha.cluster import HACluster
        from trapninja.ha.config import HAConfig
        from trapninja.ha.messages import HAMessageType, MessageFactory
        from trapninja.ha.state import HAState
        from trapninja.ha.transport import send_frame
        from fixtures.secrets import new_test_secret

        secret = new_test_secret()
        cluster = HACluster(HAConfig(tls_enabled=False, shared_secret=secret), MagicMock())
        cluster._process_message = MagicMock()
        message = MessageFactory("peer", 100, secret).create(
            HAMessageType.CLAIM_PRIMARY, HAState.PRIMARY,
        )
        for _ in range(2):
            client_sock, server_sock = socket.socketpair()
            try:
                send_frame(client_sock, message.to_bytes())
                cluster._handle_connection(server_sock, ("local", 0))
            finally:
                client_sock.close()
                server_sock.close()
        cluster._process_message.assert_called_once()

    @pytest.mark.parametrize("message_type", ["config_request", "config_push"])
    def test_plaintext_json_message_is_authenticated_and_replay_checked(self, message_type):
        """Plaintext config requests and pushes reach handlers only once per sequence."""
        from trapninja.ha.cluster import HACluster
        from trapninja.ha.config import HAConfig
        from trapninja.ha.transport import encode_authenticated_json, send_frame
        from fixtures.secrets import new_test_secret

        secret = new_test_secret()
        cluster = HACluster(HAConfig(tls_enabled=False, shared_secret=secret), MagicMock())
        handler_name = (
            "_handle_config_request_json"
            if message_type == "config_request" else "_handle_config_push_json"
        )
        message = encode_authenticated_json(
            {"type": message_type, "sender": "peer", "sequence": 1}, secret,
        )
        with patch.object(cluster, handler_name) as handler:
            for _ in range(2):
                client_sock, server_sock = socket.socketpair()
                try:
                    send_frame(client_sock, message)
                    cluster._handle_connection(server_sock, ("local", 0))
                finally:
                    client_sock.close()
                    server_sock.close()
            handler.assert_called_once()

    def test_tls_failure_does_not_downgrade(self):
        """Invalid TLS configuration fails before a plaintext listener can start."""
        from trapninja.ha.cluster import HACluster
        from trapninja.ha.config import HAConfig
        from fixtures.secrets import new_test_secret

        cluster = HACluster(
            HAConfig(
                enabled=True, shared_secret=new_test_secret(),
                tls_cert_file="/missing/cert", tls_key_file="/missing/key",
                tls_ca_file="/missing/ca",
            ),
            MagicMock(),
        )
        with patch("trapninja.ha.cluster.create_tls_contexts", side_effect=OSError), \
                patch.object(cluster, "_start_listener") as listener:
            assert cluster.start() is False
        listener.assert_not_called()

    @pytest.mark.parametrize("discover", [True, False])
    def test_plaintext_outbound_messages_use_framing(self, discover):
        """Discovery and normal sends work without attempting TLS wrapping."""
        from trapninja.ha.cluster import HACluster
        from trapninja.ha.config import HAConfig
        from trapninja.ha.messages import MessageFactory
        from trapninja.ha.state import HAState
        from fixtures.secrets import new_test_secret

        secret = new_test_secret()
        cluster = HACluster(HAConfig(tls_enabled=False, shared_secret=secret), MagicMock())
        response = MessageFactory("peer", 100, secret).status_response(
            HAState.PRIMARY, {},
        )
        with patch("trapninja.ha.cluster.socket.socket") as socket_factory, \
                patch("trapninja.ha.cluster.send_frame") as send, \
                patch("trapninja.ha.cluster.receive_frame", return_value=response.to_bytes()):
            if discover:
                assert cluster._discover_peer() is True
            else:
                cluster._send_message_to_peer(cluster.msg_factory.heartbeat(HAState.SECONDARY))
            send.assert_called_once()
            assert send.call_args.args[0] is socket_factory.return_value
            socket_factory.return_value.close.assert_called_once()


class TestHAClusterMessageFactory:
    """Tests for HACluster message factory."""

    def test_message_factory_created(self):
        """Test message factory is created with correct params."""
        from trapninja.ha.cluster import HACluster
        from trapninja.ha.config import HAConfig
        
        config = HAConfig(priority=175)
        callback = MagicMock()
        
        cluster = HACluster(config, callback)
        
        assert cluster.msg_factory is not None
        assert cluster.msg_factory.instance_id == cluster.instance_id
        assert cluster.msg_factory.priority == 175


class TestHAClusterFailoverReplay:
    """Tests for HACluster failover replay tracking."""

    def test_failover_gap_start_initially_none(self):
        """Test failover gap start is initially None."""
        from trapninja.ha.cluster import HACluster
        from trapninja.ha.config import HAConfig
        
        config = HAConfig()
        callback = MagicMock()
        
        cluster = HACluster(config, callback)
        
        assert cluster._failover_gap_start is None

    def test_status_includes_failover_gap_pending(self):
        """Test get_status includes failover_gap_pending."""
        from trapninja.ha.cluster import HACluster
        from trapninja.ha.config import HAConfig
        
        config = HAConfig()
        callback = MagicMock()
        
        cluster = HACluster(config, callback)
        
        status = cluster.get_status()
        
        assert 'failover_gap_pending' in status
        assert status['failover_gap_pending'] is False
