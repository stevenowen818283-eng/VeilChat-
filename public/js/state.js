export const state = {
  user: null,
  privateKey: null,      // CryptoKey (RSA-OAEP, decrypted in memory)
  publicKeyB64: null,
  chats: [],
  currentChat: null,
  currentChatKey: null,  // CryptoKey (AES-GCM)
  currentParticipantId: null,
  isGuest: false,
  guestChat: null,
  guestToken: null,
  socket: null,
  route: { name: 'landing', params: {} },
};
