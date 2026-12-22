import 'dart:convert';

import 'package:crypto/crypto.dart';
import 'package:flutter_hbb/models/every1s_account.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:http/http.dart' as http;
import 'package:http/testing.dart';

void main() {
  test('an unsupported native build does not send credentials', () async {
    final device = _Device(supported: false);
    final account = _account(device, (_) => fail('unexpected HTTP request'));

    await expectLater(
      account.login('user@example.test', 'password'),
      throwsA(isA<Every1sFailure>()
          .having((failure) => failure.code, 'code', 'native_unavailable')),
    );
    expect(device.calls, isEmpty);
  });

  test('first bind uses North America, explicit switch persists after logout',
      () async {
    final device = _Device();
    final regions = <String>[];
    final account = _account(device, (request) {
      expect(request.followRedirects, isFalse);
      switch (request.url.pathSegments.last) {
        case 'login':
          expect(jsonDecode(request.body), {
            'email': 'user@example.test',
            'password': 'password',
          });
          return _loginResponse();
        case 'region':
          final region = jsonDecode(request.body)['region'] as String;
          regions.add(region);
          expect(request.headers['authorization'], 'Bearer test-token');
          return _json({
            'relay_server': '$region.relay.example.test',
            if (region == 'eu') ...{
              'relay_auth': true,
              'relay_servers': [
                'na.relay.example.test',
                'eu.relay.example.test',
              ],
            },
          });
        case 'bind':
          expect(jsonDecode(request.body), {
            'rustdesk_id': '100101',
            'public_key': 'device-key',
            'registration_receipt': 'receipt',
          });
          return _json({'rustdesk_id': '100101'});
        default:
          return fail('unexpected HTTP request');
      }
    });

    await account.login(' User@Example.Test ', 'password');
    expect(account.region, Every1sRegion.northAmerica);
    expect(device.allowedRelays, isEmpty);
    expect(device.digest, sha256.convert(utf8.encode('test-token')).toString());
    expect(device.calls, [
      'setup',
      'registration',
      'remember',
      'relay:na.relay.example.test',
    ]);

    await account.selectRegion(Every1sRegion.europe);
    expect(device.allowedRelays, ['na.relay.example.test', 'eu.relay.example.test']);
    await account.logout();
    expect(account.isLoggedIn, isFalse);
    expect(device.calls.last, 'restore');
    expect(device.currentBinding?.region, Every1sRegion.europe);

    await account.login('user@example.test', 'password');
    expect(account.region, Every1sRegion.europe);
    expect(regions, ['na', 'eu', 'eu']);
  });

  test('failed bind restores the previous network and never applies relay',
      () async {
    final device = _Device();
    final account = _account(device, (request) {
      return switch (request.url.pathSegments.last) {
        'login' => _loginResponse(),
        'region' => _json({'relay_server': 'na.relay.example.test'}),
        'bind' => _json({'error': 'device_limit'}, status: 409),
        _ => fail('unexpected HTTP request'),
      };
    });

    await expectLater(
      account.login('user@example.test', 'password'),
      throwsA(isA<Every1sFailure>()
          .having((failure) => failure.code, 'code', 'device_limit')),
    );
    expect(device.calls, ['setup', 'registration', 'restore']);
    expect(account.isLoggedIn, isFalse);
    expect(device.currentBinding, isNull);
  });

  test('a reopened account can change region without sending a password',
      () async {
    final device = _Device()
      ..currentBinding = (id: '100101', region: Every1sRegion.northAmerica)
      ..savedSession = (
        email: 'user@example.test',
        binding: (id: '100101', region: Every1sRegion.northAmerica),
        token: 'test-token',
      );
    final account = _account(device, (request) {
      expect(request.url.pathSegments.last, 'region');
      expect(request.headers['authorization'], 'Bearer test-token');
      return _json({'relay_server': 'eu.relay.example.test'});
    });

    await account.resume();
    expect(account.email, 'user@example.test');
    await account.selectRegion(Every1sRegion.europe);
    expect(account.region, Every1sRegion.europe);
    expect(device.calls, ['relay:eu.relay.example.test']);
  });
}

Every1sAccount _account(
  _Device device,
  http.Response Function(http.Request) respond,
) {
  final client = MockClient((request) async => respond(request));
  addTearDown(client.close);
  return Every1sAccount(
    Every1sApi(Uri.https('api.example.test'), client),
    device,
  );
}

http.Response _loginResponse() => _json({
      'token': 'test-token',
      'id_server': 'id.example.test',
      'key': 'server-key',
      'expires_at': null,
      'active': false,
    });

http.Response _json(Map<String, dynamic> body, {int status = 200}) =>
    http.Response(jsonEncode(body), status);

class _Device implements Every1sDevice {
  _Device({this.supported = true});

  final bool supported;
  final calls = <String>[];
  Every1sBinding? currentBinding;
  Every1sSavedSession? savedSession;
  String? digest;
  List<String> allowedRelays = [];

  @override
  Future<bool> isSupported() async => supported;

  @override
  Future<Every1sSavedSession?> resume(String origin) async => savedSession;

  @override
  Future<Every1sBinding?> binding(String email) async => currentBinding;

  @override
  Future<void> beginSetup(String email, String idServer, String key) async {
    expect(idServer, 'id.example.test');
    expect(key, 'server-key');
    calls.add('setup');
  }

  @override
  Future<Every1sRegistration> registration(String sessionDigest) async {
    digest = sessionDigest;
    calls.add('registration');
    return (id: '100101', publicKey: 'device-key', receipt: 'receipt');
  }

  @override
  Future<String> sign(String message) async => 'signature';

  @override
  Future<void> rememberBinding(String email, Every1sBinding binding) async {
    currentBinding = binding;
    calls.add('remember');
  }

  @override
  Future<void> forgetBinding(String email) async => currentBinding = null;

  @override
  Future<void> applyRelay(String address, Every1sRegion region,
      {required List<String> allowedRelays,
      Every1sCredentials? credentials}) async {
    this.allowedRelays = allowedRelays;
    currentBinding = (id: currentBinding!.id, region: region);
    calls.add('relay:$address');
  }

  @override
  Future<void> restoreNetwork() async => calls.add('restore');
}
