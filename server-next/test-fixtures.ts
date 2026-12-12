// TEST FIXTURE ONLY. Synthetic X25519 private keys (PKCS#8 DER, base64) for the seeded trusted contacts, generated
// for this demo and used by nothing real. They let the checks play the recipient and open a sealed block.
// The application never imports this file: its database holds the matching public keys and nothing else.
export const TEST_ONLY_CONTACT_PRIVATE_KEYS: Record<string, string> = {
  'ala-ksiegowa': 'MC4CAQAwBQYDK2VuBCIEIPhnOM/xes8F14dFpTjr5//daC1LqC5EtWbeWSepDPVi',
  'ala-wynajem': 'MC4CAQAwBQYDK2VuBCIEIPAneVZognjSCzQB3KAZRPBU0hNYsk0i3KL+vVg5vfV3',
  'bartek-ksiegowy': 'MC4CAQAwBQYDK2VuBCIEIOhf771QGquT0sWzxvOn8bZsxfQaTqT4fM8lSGmkpmpJ',
  'celina-ksiegowa': 'MC4CAQAwBQYDK2VuBCIEIGARJKCXa0g4vxhKXNxLJumQXtz5WiQg85W8GKmZRgdi',
};
