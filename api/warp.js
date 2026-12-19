import nacl from "tweetnacl";
import { Buffer } from "buffer";

// Актуальные префиксы API Cloudflare WARP (v2.3.0+)
// Первый — основной, остальные — fallback при 429/500
const API_PREFIXES = [
  'v0a5641',
  'v0i1909051800',
  'v0a1909051800',
  'v0b1909051800',
  'v0c1909051800',
  'v0i1604021500',
  'v0a1604021500',
];

const BASE_URL = 'https://api.cloudflareclient.com';

// Заголовки, имитирующие официальное Android-приложение
const ANDROID_HEADERS = {
  'User-Agent': 'WARP for Android',
  'CF-Client-Version': 'a-6.35-4471',
  'Content-Type': 'application/json; charset=UTF-8',
  'Accept': 'application/json',
  'Accept-Language': 'en-US',
};

class CloudflareWarpClient {
  constructor() {
    this.baseUrl = `${BASE_URL}/${API_PREFIXES[0]}`;
    this.prefix = API_PREFIXES[0];
  }

  async registerClient(publicKey) {
    const requestBody = {
      install_id: '',
      tos: new Date().toISOString(),
      key: publicKey,
      fcm_token: '',
      type: 'ios',
      locale: 'en_US',
    };

    let lastError = null;

    for (const prefix of API_PREFIXES) {
      try {
        const url = `${BASE_URL}/${prefix}/reg`;

        const response = await fetch(url, {
          method: 'POST',
          headers: ANDROID_HEADERS,
          body: JSON.stringify(requestBody),
        });

        // 429 / 500 — пробуем следующий префикс
        if (response.status === 429 || response.status === 500 || response.status === 403) {
          lastError = `HTTP ${response.status} on prefix ${prefix}`;
          continue;
        }

        if (!response.ok) {
          lastError = `HTTP ${response.status} on prefix ${prefix}`;
          continue;
        }

        const data = await response.json();

        if (data.success !== false && data.result?.id && data.result?.token) {
          this.prefix = prefix;
          this.baseUrl = `${BASE_URL}/${prefix}`;
          return {
            id: data.result.id,
            token: data.result.token,
          };
        }

        lastError = `Invalid response on prefix ${prefix}`;
      } catch (error) {
        lastError = error?.message || `Network error on prefix ${prefix}`;
        continue;
      }
    }

    throw new Error(`All API prefixes failed: ${lastError || 'unknown error'}`);
  }

  async enableWarp(clientId, token) {
    const headers = {
      ...ANDROID_HEADERS,
      'Authorization': `Bearer ${token}`,
    };

    const response = await fetch(`${this.baseUrl}/reg/${clientId}`, {
      method: 'PATCH',
      headers,
      body: JSON.stringify({ warp_enabled: true }),
    });

    if (!response.ok) {
      throw new Error(`HTTP ${response.status}: ${response.statusText}`);
    }

    const data = await response.json();

    if (!data.result?.config?.peers?.[0] || !data.result?.config?.interface) {
      throw new Error('Invalid WARP configuration response structure');
    }

    return data;
  }
}

class CryptoUtils {
  static generateKeyPair() {
    const keyPair = nacl.box.keyPair();

    return {
      privateKey: Buffer.from(keyPair.secretKey).toString('base64'),
      publicKey: Buffer.from(keyPair.publicKey).toString('base64'),
    };
  }

  static stringToBase64(str) {
    return Buffer.from(str).toString('base64');
  }
}

class WarpConfigBuilder {
  // Минимальный конфиг: только ключи, адрес и endpoint.
  // Все параметры обфускации (Jc/Jmin/Jmax/S1/S2/H1-H4/I1/I5/H3) подставляет фронт.
  static build(params) {
    const { privateKey, publicKey, clientIPv4, clientIPv6, endpoint } = params;

    return [
      '[Interface]',
      `PrivateKey = ${privateKey}`,
      `Address = ${clientIPv4}, ${clientIPv6}`,
      '[Peer]',
      `PublicKey = ${publicKey}`,
      `Endpoint = ${endpoint}`,
    ].join('\n');
  }
}

const ENDPOINT_MAP = {
  'standard': { endpoint: 'engage.cloudflareclient.com:2408', name: 'Cloudflare WARP' },
  'fr':       { endpoint: '147.135.212.152:5242', name: 'Roubaix, FR' },
  'pl':       { endpoint: '51.38.153.32:5242', name: 'Warsaw, PL' },
  'de':       { endpoint: '51.38.107.252:5242', name: 'Frankfurt, DE' },
  'ro':       { endpoint: '107.149.201.95:5242', name: 'Bucharest, RO' },
  'se':       { endpoint: '46.59.10.17:56931', name: 'Sweden, SE' },
  'jp':       { endpoint: '43.230.163.210:12602', name: 'Japan, JP' },
};

export default async function handler(req, res) {
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('Access-Control-Allow-Methods', 'POST, GET, OPTIONS');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type');

  if (req.method === 'OPTIONS') {
    return res.status(200).end();
  }

  try {
    let configKey = 'standard';

    if (req.method === 'GET') {
      configKey = req.query?.type || 'standard';
    } else if (req.method === 'POST') {
      configKey = req.body?.type || 'standard';
    }

    const config = ENDPOINT_MAP[configKey];
    if (!config) {
      throw new Error(`Invalid config type: ${configKey}`);
    }

    const keyPair = CryptoUtils.generateKeyPair();

    const cloudflareClient = new CloudflareWarpClient();
    const { id: clientId, token } = await cloudflareClient.registerClient(keyPair.publicKey);
    const warpConfig = await cloudflareClient.enableWarp(clientId, token);

    const peer = warpConfig.result.config.peers[0];
    const interfaceConfig = warpConfig.result.config.interface;

    const finalConfig = WarpConfigBuilder.build({
      privateKey: keyPair.privateKey,
      publicKey: peer.public_key,
      clientIPv4: interfaceConfig.addresses.v4,
      clientIPv6: interfaceConfig.addresses.v6,
      endpoint: config.endpoint,
    });

    const configBase64 = CryptoUtils.stringToBase64(finalConfig);

    return res.status(200).json({
      success: true,
      content: configBase64,
      configName: config.name,
      type: configKey,
    });
  } catch (error) {
    return res.status(500).json({
      success: false,
      message: error.message || 'Ошибка при генерации конфигурации',
    });
  }
}
