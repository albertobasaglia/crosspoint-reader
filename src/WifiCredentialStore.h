#pragma once
#include <string>
#include <vector>

struct WifiCredential {
  std::string ssid;
  std::string password;  // Stored obfuscated in file
};

/**
 * Singleton class for storing WiFi credentials on the SD card.
 * Credentials are stored in /.crosspoint/wifi.bin with basic
 * XOR obfuscation.
 * * Supports standard and hidden networks. Hidden networks are stored
 * with a control-character prefix to distinguish them without altering
 * the binary file format.
 */
class WifiCredentialStore {
 private:
  static WifiCredentialStore instance;
  std::vector<WifiCredential> credentials;

  static constexpr size_t MAX_NETWORKS = 8;
  
  // ASCII Unit Separator (non-printable) used to mark hidden networks internally.
  // This allows retrocompatibility as it is just part of the string to the file system.
  static constexpr char HIDDEN_PREFIX = '\x1F';

  // Private constructor for singleton
  WifiCredentialStore() = default;

  // XOR obfuscation (symmetric - same for encode/decode)
  void obfuscate(std::string& data) const;

  // Helper to check if an internal SSID string is marked as hidden
  bool isInternalHidden(const std::string& ssid) const {
    return !ssid.empty() && ssid[0] == HIDDEN_PREFIX;
  }

 public:
  // Delete copy constructor and assignment
  WifiCredentialStore(const WifiCredentialStore&) = delete;
  WifiCredentialStore& operator=(const WifiCredentialStore&) = delete;

  // Get singleton instance
  static WifiCredentialStore& getInstance() { return instance; }

  // Save/load from SD card
  bool saveToFile() const;
  bool loadFromFile();

  /**
   * Add a credential.
   * @param ssid The network name (without prefixes)
   * @param password The network password
   * @param isHidden If true, the network is marked as hidden internally
   */
  bool addCredential(const std::string& ssid, const std::string& password, bool isHidden = false);
  
  // Remove a credential (searches for both standard and hidden variants)
  bool removeCredential(const std::string& ssid);
  
  // Find a credential (searches for both standard and hidden variants)
  const WifiCredential* findCredential(const std::string& ssid) const;

  // Get all stored credentials (returns raw storage, including hidden prefixes)
  const std::vector<WifiCredential>& getCredentials() const { return credentials; }

  // Check if a network is saved
  bool hasSavedCredential(const std::string& ssid) const;

  // Clear all credentials
  void clearAll();

  /**
   * Returns a list of hidden networks only.
   * The returned SSIDs are sanitized (the internal prefix is stripped).
   */
  std::vector<WifiCredential> getHiddenNetworks() const;
};

// Helper macro to access credentials store
#define WIFI_STORE WifiCredentialStore::getInstance()
