import 'dart:async';
import 'dart:convert';

import 'package:flutter/foundation.dart';
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:http/http.dart' as http;

import '../../models/every1s_account.dart';

const every1sApiUrl = String.fromEnvironment('EVERY1S_API_URL');

class Every1sAccountPanel extends StatefulWidget {
  const Every1sAccountPanel({super.key});

  static ValueListenable<bool> get accountOperation =>
      _Every1sAccountPanelState._busy;

  static bool get managesNetwork {
    final session = _Every1sAccountPanelState._session;
    return session != null && (session.isLoggedIn || session.needsRestore);
  }

  static bool get canOpenNetworkSettings =>
      !accountOperation.value && !managesNetwork;

  static Future<bool> initialize() => _Every1sAccountPanelState.initialize();

  @override
  State<Every1sAccountPanel> createState() => _Every1sAccountPanelState();
}

class _Every1sAccountPanelState extends State<Every1sAccountPanel> {
  // The settings tab can close while a request is in flight.
  static final _busy = ValueNotifier(false);
  static Every1sAccount? _session;
  static Future<bool>? _initializing;

  final _email = TextEditingController();
  final _password = TextEditingController();
  Every1sRegion? _selection;
  bool? _supported;
  String? _error;

  @override
  void initState() {
    super.initState();
    unawaited(_checkSupport());
  }

  static Future<bool> initialize() => _initializing ??=
      Future<bool>.microtask(_initialize).whenComplete(() {
        _initializing = null;
      });

  static Future<bool> _initialize() async {
    if (_busy.value) return _session != null;
    _busy.value = true;
    try {
      final account = _session ??= Every1sAccount(
        Every1sApi(Uri.parse(every1sApiUrl), http.Client()),
        _WindowsEvery1sDevice(),
      );
      if (!await account.isSupported()) return false;
      await account.resume();
      return true;
    } finally {
      _busy.value = false;
    }
  }

  Future<void> _checkSupport() async {
    if (_error != null) setState(() => _error = null);
    try {
      final supported = await initialize();
      if (!mounted) return;
      setState(() => _supported = supported);
      final account = _session;
      if (supported &&
          account != null &&
          account.isLoggedIn &&
          !account.statusKnown) {
        await _run((a) => a.refreshStatus());
      }
    } on FormatException {
      if (mounted) setState(() => _error = _errorMessage('invalid_api_url'));
    } on Every1sFailure catch (failure) {
      if (mounted) setState(() => _error = _errorMessage(failure.code));
    } on PlatformException {
      if (mounted) {
        setState(() => _error =
            'Could not read the every1s account from the RustDesk service.');
      }
    } on MissingPluginException {
      if (mounted) setState(() => _supported = false);
    }
  }

  @override
  void dispose() {
    _email.dispose();
    _password.dispose();
    super.dispose();
  }

  Future<void> _run(Future<void> Function(Every1sAccount) action) async {
    if (_busy.value || _session == null) return;
    _error = null;
    _busy.value = true;
    try {
      await action(_session!);
      _selection = _session!.region;
    } on Every1sFailure catch (failure) {
      _error = _errorMessage(failure.code);
    } on TimeoutException {
      _error = 'The request timed out. Try again.';
    } on http.ClientException {
      _error = 'Could not connect to every1s. Try again.';
    } on PlatformException {
      _error = 'Could not update the device settings. Try again.';
    } on MissingPluginException {
      _supported = false;
    } finally {
      _busy.value = false;
    }
  }

  Future<bool> _confirm(String title) async {
    return await showDialog<bool>(
          context: context,
          builder: (context) => AlertDialog(
            title: Text(title),
            actions: [
              TextButton(
                onPressed: () => Navigator.pop(context, false),
                child: Text(
                  MaterialLocalizations.of(context).cancelButtonLabel,
                ),
              ),
              FilledButton(
                onPressed: () => Navigator.pop(context, true),
                child: Text(MaterialLocalizations.of(context).okButtonLabel),
              ),
            ],
          ),
        ) ??
        false;
  }

  @override
  Widget build(BuildContext context) {
    return ValueListenableBuilder<bool>(
      valueListenable: _busy,
      builder: (context, busy, child) {
        final account = _session;
        return Padding(
          padding: const EdgeInsets.all(16),
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              if (account != null && _supported == null && _error == null)
                const LinearProgressIndicator(),
              if (_supported == false)
                Text(_errorMessage('native_unavailable')),
              if (_supported == false || (_supported == null && _error != null))
                TextButton(
                  onPressed: busy ? null : _checkSupport,
                  child: const Text('Retry service connection'),
                ),
              if (_supported == true && account != null) ...[
                if (account.needsRestore)
                  OutlinedButton(
                    onPressed: busy ? null : () => _run((a) => a.logout()),
                    child: const Text('Restore network settings'),
                  )
                else if (account.isLoggedIn)
                  ..._signedIn(account, busy)
                else
                  ..._signIn(busy),
              ],
              if (busy) const LinearProgressIndicator(),
              if (_error != null)
                Text(
                  _error!,
                  style: TextStyle(color: Theme.of(context).colorScheme.error),
                ),
            ],
          ),
        );
      },
    );
  }

  List<Widget> _signIn(bool busy) {
    return [
      TextField(
        controller: _email,
        enabled: !busy,
        keyboardType: TextInputType.emailAddress,
        decoration: const InputDecoration(labelText: 'Email'),
      ),
      TextField(
        controller: _password,
        enabled: !busy,
        obscureText: true,
        autocorrect: false,
        enableSuggestions: false,
        decoration: const InputDecoration(labelText: 'Password'),
      ),
      const SizedBox(height: 8),
      FilledButton(
        onPressed: busy
            ? null
            : () {
                final email = _email.text.trim();
                final password = _password.text;
                if (email.isEmpty || password.isEmpty) {
                  setState(() => _error = 'Enter your email and password.');
                  return;
                }
                _password.clear();
                _run((a) => a.login(email, password));
              },
        child: const Text('Sign in to every1s'),
      ),
    ];
  }

  List<Widget> _signedIn(Every1sAccount account, bool busy) {
    final region = account.region!;
    final selection = _selection ?? region;
    final expiry = account.expiresAt;
    final date = expiry == null
        ? null
        : MaterialLocalizations.of(context).formatMediumDate(expiry.toLocal());
    return [
      Text(account.email!),
      Text('Bound RustDesk ID: ${account.id}'),
      Text(!account.statusKnown
          ? 'Subscription status unavailable'
          : date == null
              ? 'No active subscription'
              : '${account.active ? "Expires" : "Expired"}: $date'),
      const SizedBox(height: 8),
      Text('Current relay: ${region.label}'),
      DropdownButton<Every1sRegion>(
        value: selection,
        onChanged: busy ? null : (value) => setState(() => _selection = value),
        items: [
          for (final region in Every1sRegion.values)
            DropdownMenuItem(value: region, child: Text(region.label)),
        ],
      ),
      Wrap(
        spacing: 8,
        children: [
          FilledButton(
            onPressed: busy
                ? null
                : () async {
                    if (await _confirm('Use ${selection.label} relay?') &&
                        mounted) {
                      await _run((a) => a.selectRegion(selection));
                    }
                  },
            child: Text(selection == region
                ? 'Refresh relay address'
                : 'Apply relay region'),
          ),
          OutlinedButton(
            onPressed: busy ? null : () => _run((a) => a.refreshStatus()),
            child: const Text('Refresh service status'),
          ),
          TextButton(
            onPressed: busy ? null : () => _run((a) => a.logout()),
            child: const Text('Sign out'),
          ),
          TextButton(
            onPressed: busy
                ? null
                : () async {
                    if (await _confirm('Unbind this device?') && mounted) {
                      await _run((a) => a.unbind());
                    }
                  },
            child: const Text('Unbind this device'),
          ),
        ],
      ),
    ];
  }
}

String _errorMessage(String code) {
  return switch (code) {
    'invalid_api_url' => 'This build has an invalid every1s API URL.',
    'invalid_credentials' => 'Email or password is incorrect.',
    'email_unverified' => 'Verify your email before signing in.',
    'unauthorized' ||
    'reauthentication_required' =>
      'Sign out and sign in again to renew your session.',
    'device_limit' => 'All five device slots are in use.',
    'conflicting_device' => 'This RustDesk ID or device is already bound.',
    'service_unconfigured' => 'The requested every1s server is unavailable.',
    'restore_failed' => 'Could not restore the previous network settings.',
    'host_unavailable' => 'The RustDesk service is unavailable. Try again.',
    'native_unavailable' =>
      'This build does not support every1s device binding.',
    _ => 'Could not complete the every1s request. Try again.',
  };
}

class _WindowsEvery1sDevice implements Every1sDevice {
  static const _channel = MethodChannel('org.rustdesk.rustdesk/every1s');
  Future<bool>? _support;

  Future<T?> _request<T>(String method, [Map<String, Object>? args]) async {
    final response = await _channel.invokeMethod<String>(
      'request',
      jsonEncode({'method': method, 'args': args}),
    );
    if (response == null) throw const Every1sFailure('invalid_response');

    final Object? envelope;
    try {
      envelope = jsonDecode(response);
    } on FormatException {
      throw const Every1sFailure('invalid_response');
    }
    if (envelope is! Map<String, dynamic>) {
      throw const Every1sFailure('invalid_response');
    }
    final error = envelope['error'];
    if (error is String) {
      if (error == 'native_unavailable') {
        throw const Every1sFailure('host_unavailable');
      }
      throw PlatformException(code: 'every1s_native_error', message: error);
    }
    final result = envelope['result'];
    if (!envelope.containsKey('result') || (result != null && result is! T)) {
      throw const Every1sFailure('invalid_response');
    }
    return result as T?;
  }

  @override
  Future<bool> isSupported() => _support ??= _probeSupport().then((supported) {
        if (!supported) _support = null;
        return supported;
      });

  Future<bool> _probeSupport() async {
    try {
      return await _request<int>('capabilities')
              .timeout(const Duration(seconds: 4)) ==
          2;
    } on MissingPluginException {
      return false;
    } on PlatformException {
      return false;
    } on TimeoutException {
      return false;
    } on Every1sFailure {
      return false;
    }
  }

  @override
  Future<Every1sSavedSession?> resume(String origin) async {
    final data =
        await _request<Map<String, dynamic>>('resume', {'origin': origin});
    if (data == null) return null;
    return (
      email: requiredEvery1sField(data, 'email'),
      binding: _binding(data),
      token: requiredEvery1sField(data, 'token'),
    );
  }

  @override
  Future<Every1sBinding?> binding(String email) async {
    final data = await _request<Map<String, dynamic>>(
      'binding',
      {'email': email},
    );
    return data == null ? null : _binding(data);
  }

  Every1sBinding _binding(Map<String, dynamic> data) {
    final region = Every1sRegion.values.firstWhere(
      (region) => region.code == data['region'],
      orElse: () => throw const Every1sFailure('invalid_response'),
    );
    return (id: requiredEvery1sField(data, 'rustdesk_id'), region: region);
  }

  @override
  Future<void> beginSetup(String email, String idServer, String key) async {
    await _request<Object>('beginSetup', {
      'email': email,
      'id_server': idServer,
      'key': key,
    });
  }

  @override
  Future<Every1sRegistration> registration(String sessionDigest) async {
    final data = await _request<Map<String, dynamic>>(
      'registration',
      {'session_sha256': sessionDigest},
    );
    if (data == null) throw const Every1sFailure('invalid_response');
    return (
      id: requiredEvery1sField(data, 'rustdesk_id'),
      publicKey: requiredEvery1sField(data, 'public_key'),
      receipt: requiredEvery1sField(data, 'registration_receipt'),
    );
  }

  @override
  Future<String> sign(String message) async {
    final signature = await _request<String>('sign', {
      'message': message,
    });
    if (signature == null || signature.isEmpty) {
      throw const Every1sFailure('invalid_response');
    }
    return signature;
  }

  @override
  Future<void> rememberBinding(String email, Every1sBinding binding) async {
    await _request<Object>('rememberBinding', {
      'email': email,
      'rustdesk_id': binding.id,
      'region': binding.region.code,
    });
  }

  @override
  Future<void> forgetBinding(String email) async {
    await _request<Object>('forgetBinding', {'email': email});
  }

  @override
  Future<void> applyRelay(String address, Every1sRegion region,
      {required List<String> allowedRelays,
      Every1sCredentials? credentials}) async {
    await _request<Object>('applyRelay', {
      'relay_server': address,
      'region': region.code,
      'relay_servers': allowedRelays,
      if (credentials != null)
        'session': {'origin': credentials.origin, 'token': credentials.token},
    });
  }

  @override
  Future<void> restoreNetwork() async {
    await _request<Object>('restoreNetwork');
  }
}
