import 'dart:convert';

import 'package:crypto/crypto.dart';
import 'package:http/http.dart' as http;

enum Every1sRegion {
  asiaPacific('ap', 'Asia Pacific'),
  northAmerica('na', 'North America'),
  europe('eu', 'Europe');

  const Every1sRegion(this.code, this.label);

  final String code;
  final String label;
}

class Every1sFailure implements Exception {
  const Every1sFailure(this.code);

  final String code;
}

typedef Every1sRegistration = ({String id, String publicKey, String receipt});
typedef Every1sBinding = ({String id, Every1sRegion region});
typedef Every1sCredentials = ({String origin, String token});
typedef Every1sSavedSession =
    ({String email, Every1sBinding binding, String token});

abstract class Every1sDevice {
  Future<bool> isSupported();
  Future<Every1sSavedSession?> resume(String origin);
  Future<Every1sBinding?> binding(String email);

  // The native service journals the old configuration before applying ID/key.
  Future<void> beginSetup(String email, String idServer, String key);
  Future<Every1sRegistration> registration(String sessionDigest);

  Future<String> sign(String message);
  Future<void> rememberBinding(String email, Every1sBinding binding);
  Future<void> forgetBinding(String email);

  // Applies the address and records the region together in native storage.
  Future<void> applyRelay(String address, Every1sRegion region,
      {required List<String> allowedRelays,
      Every1sCredentials? credentials});

  // Restores the journaled settings, disables paid mode, and keeps the binding.
  Future<void> restoreNetwork();
}

class Every1sApi {
  Every1sApi(this._origin, this._client) {
    if (_origin.scheme != 'https' ||
        _origin.host.isEmpty ||
        _origin.userInfo.isNotEmpty ||
        _origin.hasQuery ||
        _origin.hasFragment ||
        (_origin.path.isNotEmpty && _origin.path != '/')) {
      throw const Every1sFailure('invalid_api_url');
    }
  }

  final Uri _origin;
  final http.Client _client;

  Future<Map<String, dynamic>> _send(
    String action, {
    String? token,
    Map<String, String>? body,
  }) async {
    final request = http.Request(
      body == null ? 'GET' : 'POST',
      _origin.replace(path: '/api/v1/client/$action'),
    )..followRedirects = false;
    request.headers['Accept'] = 'application/json';
    if (token != null) {
      request.headers['Authorization'] = 'Bearer $token';
    }
    if (body != null) {
      request.headers['Content-Type'] = 'application/json; charset=UTF-8';
      request.body = jsonEncode(body);
    }

    final response = await _client
        .send(request)
        .then(http.Response.fromStream)
        .timeout(const Duration(seconds: 15));
    final successful = response.statusCode >= 200 && response.statusCode < 300;
    Map<String, dynamic> data = {};
    if (response.bodyBytes.isNotEmpty) {
      try {
        final decoded = jsonDecode(utf8.decode(response.bodyBytes));
        if (decoded is! Map<String, dynamic>) throw const FormatException();
        data = decoded;
      } on FormatException {
        if (successful) throw const Every1sFailure('invalid_response');
      }
    }
    if (!successful) {
      final error = data['error'];
      throw Every1sFailure(error is String ? error : 'request_failed');
    }
    return data;
  }
}

class Every1sAccount {
  Every1sAccount(this._api, this._device);

  final Every1sApi _api;
  final Every1sDevice _device;

  String? _token;
  String? _email;
  String? _id;
  Every1sRegion? _region;
  DateTime? _expiresAt;
  bool _active = false;
  bool _statusKnown = false;
  bool _needsRestore = false;

  String? get email => _email;
  String? get id => _id;
  Every1sRegion? get region => _region;
  DateTime? get expiresAt => _expiresAt;
  bool get active => _active;
  bool get statusKnown => _statusKnown;
  bool get isLoggedIn => _token != null;
  bool get needsRestore => _needsRestore;

  Future<bool> isSupported() => _device.isSupported();

  Future<void> resume() async {
    if (isLoggedIn || needsRestore) return;
    final saved = await _device.resume(_api._origin.origin);
    if (saved == null) return;
    _token = saved.token;
    _email = saved.email;
    _id = saved.binding.id;
    _region = saved.binding.region;
  }

  Future<void> login(String inputEmail, String password) async {
    if (isLoggedIn || needsRestore) {
      throw const Every1sFailure('logout_required');
    }
    if (!await _device.isSupported()) {
      throw const Every1sFailure('native_unavailable');
    }

    final email = inputEmail.trim().toLowerCase();
    final response = await _api._send('login', body: {
      'email': email,
      'password': password,
    });
    final token = requiredEvery1sField(response, 'token');
    final idServer = requiredEvery1sField(response, 'id_server');
    final key = requiredEvery1sField(response, 'key');
    final status = _readStatus(response);
    final previous = await _device.binding(email);
    final region = previous?.region ?? Every1sRegion.northAmerica;
    final relay = await _relayConfig(token, region);
    final digest = sha256.convert(utf8.encode(token)).toString();

    _needsRestore = true;
    try {
      await _device.beginSetup(email, idServer, key);
      final registration = await _device.registration(digest);
      if (previous != null && previous.id != registration.id) {
        try {
          await _replaceId(token, previous.id, registration);
        } on Every1sFailure catch (error) {
          if (error.code != 'binding_not_found') rethrow;
          // The Web binding was removed or already replaced. This is a fresh
          // explicit login, so it can request a binding again.
          await _bind(token, registration);
        }
      } else {
        await _bind(token, registration);
      }
      await _device.rememberBinding(
        email,
        (id: registration.id, region: region),
      );
      await _device.applyRelay(relay.address, region,
          allowedRelays: relay.allowed,
          credentials: (origin: _api._origin.origin, token: token));
      _id = registration.id;
    } catch (_) {
      await _restore();
      rethrow;
    }

    _token = token;
    _email = email;
    _region = region;
    _expiresAt = status.expiresAt;
    _active = status.active;
    _statusKnown = true;
    _needsRestore = false;
  }

  Future<void> selectRegion(Every1sRegion region) async {
    final relay = await _relayConfig(_requireToken(), region);
    await _device.applyRelay(relay.address, region, allowedRelays: relay.allowed);
    _region = region;
  }

  Future<void> refreshStatus() async {
    final response = await _api._send('status', token: _requireToken());
    final status = _readStatus(response);
    _expiresAt = status.expiresAt;
    _active = status.active;
    _statusKnown = true;
  }

  Future<void> unbind() async {
    final token = _requireToken();
    final id = _id!;
    final signature = await _device.sign('every1s-unbind-v1\n$id');
    try {
      await _api._send('unbind', token: token, body: {
        'rustdesk_id': id,
        'signature': signature,
      });
    } on Every1sFailure catch (error) {
      if (error.code != 'binding_not_found') rethrow;
    }

    try {
      await _device.forgetBinding(_email!);
    } finally {
      await logout();
    }
  }

  Future<void> logout() async {
    if (!isLoggedIn && !needsRestore) return;
    _needsRestore = true;
    _token = null;
    _email = null;
    _id = null;
    _region = null;
    _expiresAt = null;
    _active = false;
    _statusKnown = false;
    await _restore();
  }

  Future<void> _restore() async {
    try {
      await _device.restoreNetwork();
      _needsRestore = false;
    } on Exception {
      throw const Every1sFailure('restore_failed');
    }
  }

  String _requireToken() {
    final token = _token;
    if (token == null) throw const Every1sFailure('login_required');
    return token;
  }

  Future<({String address, List<String> allowed})> _relayConfig(
      String token, Every1sRegion region) async {
    final response = await _api._send(
      'region',
      token: token,
      body: {'region': region.code},
    );
    final auth = response['relay_auth'];
    if (response.containsKey('relay_auth') && auth is! bool) {
      throw const Every1sFailure('invalid_response');
    }
    final address = requiredEvery1sField(response, 'relay_server');
    if (auth != true) {
      return (address: address, allowed: const <String>[]);
    }
    final servers = response['relay_servers'];
    if (servers is! List ||
        servers.any((value) => value is! String || value.isEmpty) ||
        !servers.contains(address)) {
      throw const Every1sFailure('invalid_response');
    }
    return (address: address, allowed: List<String>.from(servers));
  }

  Future<void> _bind(String token, Every1sRegistration registration) async {
    final response = await _api._send('bind', token: token, body: {
      'rustdesk_id': registration.id,
      'public_key': registration.publicKey,
      'registration_receipt': registration.receipt,
    });
    _checkBoundId(response, registration.id);
  }

  Future<void> _replaceId(
    String token,
    String oldId,
    Every1sRegistration registration,
  ) async {
    final newId = registration.id;
    final signature = await _device.sign(
      'every1s-replace-id-v1\n$oldId\n$newId',
    );
    final response = await _api._send('replace-id', token: token, body: {
      'old_rustdesk_id': oldId,
      'rustdesk_id': newId,
      'signature': signature,
      'registration_receipt': registration.receipt,
    });
    _checkBoundId(response, newId);
  }
}

String requiredEvery1sField(Map<String, dynamic> data, String key) {
  final value = data[key];
  if (value is String && value.trim().isNotEmpty) return value;
  throw const Every1sFailure('invalid_response');
}

void _checkBoundId(Map<String, dynamic> response, String expected) {
  if (requiredEvery1sField(response, 'rustdesk_id') != expected) {
    throw const Every1sFailure('invalid_response');
  }
}

({DateTime? expiresAt, bool active}) _readStatus(
  Map<String, dynamic> response,
) {
  final active = response['active'];
  final rawExpiry = response['expires_at'];
  if (active is! bool || !response.containsKey('expires_at')) {
    throw const Every1sFailure('invalid_response');
  }
  if (rawExpiry == null && !active) return (expiresAt: null, active: false);
  final expiry = rawExpiry is String ? DateTime.tryParse(rawExpiry) : null;
  if (expiry == null) throw const Every1sFailure('invalid_response');
  return (expiresAt: expiry, active: active);
}
