<script>
  import { onMount } from "svelte";
  import Entry from "./lib/components/screens/Entry.svelte";
  import CommandCenter from "./lib/components/screens/CommandCenter.svelte";
  import Vault from "./lib/components/screens/Vault.svelte";
  import CanaryTrap from "./lib/components/screens/CanaryTrap.svelte";
  import DeadMansSwitch from "./lib/components/screens/DeadMansSwitch.svelte";
  import SystemSettings from "./lib/components/screens/SystemSettings.svelte";
  import { api } from "./lib/services/api.js";
  import { securitySettings } from "./lib/stores/settings.js";
  import Modal from "./lib/components/ui/Modal.svelte";
  import ErrorBoundary from "./lib/components/ui/ErrorBoundary.svelte";

  let currentScreen = "entry";
  let isAuthenticated = false;

  let lastActivity = Date.now();
  let showExpirationModal = false;
  let errorBoundaryKey = 0;

  let isHardwareSession = false;
  let heartbeatInterval;

  let showLogoutConfirm = false;
  let isLoggingOut = false;

  // Load saved screen from localStorage on init
  function getSavedScreen() {
    try {
      const saved = localStorage.getItem("sv_current_screen");
      if (
        saved &&
        ["dashboard", "vault", "trap", "dms", "settings"].includes(saved)
      ) {
        return saved;
      }
    } catch (e) {
      // localStorage not available
    }
    return "dashboard";
  }

  function saveScreen(screen) {
    try {
      localStorage.setItem("sv_current_screen", screen);
    } catch (e) {
      // localStorage not available
    }
  }

  onMount(() => {
    // Check if already logged in by making an API call
    checkAuth();

    // Listen for auth success
    window.addEventListener("auth-success", (e) => {
      const event = /** @type {CustomEvent} */ (e);
      isAuthenticated = true;
      currentScreen = "dashboard"; // Explicit login always goes to dashboard
      saveScreen("dashboard");
      isHardwareSession = event.detail?.hardware || false;
      loadUserSettings();

      if (isHardwareSession) {
        startHardwareHeartbeat();
      }
    });

    // Listen for manual navigation events
    window.addEventListener("navigate", (e) => {
      const event = /** @type {CustomEvent} */ (e);
      if (event.detail) {
        currentScreen = event.detail;
      }
    });

    // Listen for session expiration
    window.addEventListener("session-expired", () => {
      if (isAuthenticated) {
        showExpirationModal = true;
        stopHardwareHeartbeat();
      }
    });

    const lockInterval = setInterval(checkAutoLock, 30000); // Check every 30s
    window.addEventListener("mousemove", resetTimer);
    window.addEventListener("keydown", resetTimer);
    window.addEventListener("click", resetTimer);

    return () => {
      clearInterval(lockInterval);
      stopHardwareHeartbeat();
      window.removeEventListener("mousemove", resetTimer);
      window.removeEventListener("keydown", resetTimer);
      window.removeEventListener("click", resetTimer);
    };
  });

  function startHardwareHeartbeat() {
    if (heartbeatInterval) clearInterval(heartbeatInterval);

    heartbeatInterval = setInterval(async () => {
      try {
        // In a real browser, we might use WebAuthn assertion here.
        // For this simulation, we'll check if the 'virtual' key is present.
        // Most YubiKey users leave it plugged in.
        await api.sendHardwareHeartbeat(true);
      } catch (err) {
        if (err.status === 423) {
          showExpirationModal = true;
          stopHardwareHeartbeat();
        }
      }
    }, 5000); // Check every 5s
  }

  function stopHardwareHeartbeat() {
    if (heartbeatInterval) {
      clearInterval(heartbeatInterval);
      heartbeatInterval = null;
    }
  }

  async function loadUserSettings() {
    try {
      const settings = await api.getUserSettings();
      securitySettings.set({
        auto_lock_enabled: settings.auto_lock_enabled || false,
        secure_delete_enabled: settings.secure_delete_enabled || false,
        canary_trap_enabled: settings.canary_trap_enabled || false,
        read_only: settings.read_only || false,
        emergency_mode: settings.emergency_mode || false,
        dms_payload_message: settings.dms_payload_message || "",
      });
    } catch (err) {
      console.error("Failed to load settings for auto-lock:", err);
    }
  }

  function resetTimer() {
    lastActivity = Date.now();
  }

  async function checkAuth() {
    try {
      // Make an API call to check if session is valid
      // This works because the cookie is sent automatically with credentials: 'include'
      const response = await fetch("/api/user/settings", {
        method: "GET",
        credentials: "include",
      });
      if (response.ok) {
        isAuthenticated = true;
        currentScreen = getSavedScreen(); // Use saved screen instead of hardcoded 'dashboard'
        loadUserSettings();
      }
    } catch (err) {
      // Not logged in or session expired - this is expected behavior
    }
  }

  function checkAutoLock() {
    if (!isAuthenticated || !$securitySettings.auto_lock_enabled) return;
    const now = Date.now();
    const inactiveTime = now - lastActivity;
    if (inactiveTime > 30 * 60 * 1000) {
      // 30 mins
      logout();
    }
  }

  function navigate(screen) {
    currentScreen = screen;
    saveScreen(screen); // Save to localStorage
  }

  function triggerLogout() {
    showLogoutConfirm = true;
  }

  async function confirmLogout() {
    showLogoutConfirm = false;
    isLoggingOut = true;

    // Give the user a moment to see the "Clearing Keys" state (and let API finish)
    const logoutPromise = api.logout();

    setTimeout(async () => {
      await logoutPromise;
      isAuthenticated = false;
      isLoggingOut = false;
      currentScreen = "entry";
      try {
        localStorage.removeItem("sv_current_screen");
      } catch (e) {}
    }, 2000);
  }

  async function logout() {
    // Direct logout (used for auto-lock or expired sessions)
    await api.logout();
    isAuthenticated = false;
    isLoggingOut = false;
    currentScreen = "entry";
    try {
      localStorage.removeItem("sv_current_screen");
    } catch (e) {}
  }

  function handleBoundaryReset() {
    errorBoundaryKey += 1;
  }
</script>

<main>
  <ErrorBoundary key={errorBoundaryKey} on:reset={handleBoundaryReset}>
    {#if !isAuthenticated}
      <Entry />
    {:else}
      <!-- Navigation -->
      <nav class="main-nav glass-card">
        <div
          class="nav-brand text-mono glow"
          on:click={() => navigate("dashboard")}
          on:keydown={() => navigate("dashboard")}
          role="button"
          tabindex="0"
          style="cursor: pointer; color: #7fff7f; text-decoration: none;"
        >
          SHADOW VAULT
          {#if isHardwareSession}
            <span class="badge-hardware">PHYSICAL_KEY_ACTIVE</span>
          {/if}
          {#if $securitySettings.emergency_mode}
            <span class="badge-emergency">EMERGENCY_ACCESS</span>
          {/if}
        </div>
        <div class="nav-links">
          {#if !$securitySettings.emergency_mode}
            <button
              class:active={currentScreen === "dashboard"}
              on:click={() => navigate("dashboard")}
            >
            DASHBOARD
            </button>
          {/if}
          <button
            class:active={currentScreen === "vault"}
            on:click={() => navigate("vault")}
          >
            VAULT
          </button>
          {#if !$securitySettings.emergency_mode}
            <button
              class:active={currentScreen === "trap"}
              on:click={() => navigate("trap")}
            >
              SECURITY TRAPS
            </button>
            <button
              class:active={currentScreen === "dms"}
              on:click={() => navigate("dms")}
            >
              DEAD MAN'S SWITCH
            </button>
            <button
              class:active={currentScreen === "settings"}
              on:click={() => navigate("settings")}
            >
              SETTINGS
            </button>
          {/if}
          <button class="btn-logout" on:click={triggerLogout}> LOGOUT </button>
        </div>
      </nav>

      <!-- Screen Content -->
      <div class="screen-container">
        {#if currentScreen === "dashboard"}
          {#if !$securitySettings.emergency_mode}
            <CommandCenter />
          {:else}
            <Vault />
          {/if}
        {:else if currentScreen === "vault"}
          <Vault />
        {:else if currentScreen === "trap"}
          {#if !$securitySettings.emergency_mode}
            <CanaryTrap />
          {:else}
            <Vault />
          {/if}
        {:else if currentScreen === "dms"}
          {#if !$securitySettings.emergency_mode}
            <DeadMansSwitch />
          {:else}
            <Vault />
          {/if}
        {:else if currentScreen === "settings"}
          {#if !$securitySettings.emergency_mode}
            <SystemSettings />
          {:else}
            <Vault />
          {/if}
        {/if}
      </div>

      <!-- Global Expiration Modal -->
      <Modal
        show={showExpirationModal}
        title="SESSION EXPIRED"
        critical={true}
        on:close={() => {
          showExpirationModal = false;
          logout();
        }}
      >
        <p class="text-center font-medium">
          Your session timed out or was disconnected. Please sign back in to continue.
        </p>
        <div slot="footer">
          <button
            class="btn-neon"
            on:click={() => {
              showExpirationModal = false;
              logout();
            }}
          >
            RETURN TO LOGIN
          </button>
        </div>
      </Modal>

      <!-- Logout Confirmation Modal -->
      <Modal
        show={showLogoutConfirm}
        title="LOGOUT"
        critical={true}
        on:close={() => (showLogoutConfirm = false)}
      >
        <p class="text-center font-medium">
          Are you sure you want to logout?
        </p>
        <div slot="footer" class="flex justify-center gap-4">
          <button
            class="btn-ghost"
            on:click={() => (showLogoutConfirm = false)}
          >
            CANCEL
          </button>
          <button class="btn-danger" on:click={confirmLogout}>
            CONFIRM
          </button>
        </div>
      </Modal>

      <!-- Logging Out Overlay -->
      {#if isLoggingOut}
        <div class="logging-out-overlay">
          <div class="terminal-container glass-card text-center p-12">
            <div class="spinner-large mb-8"></div>
            <h2 class="logout-text-svelte pulse-text">
              LOGGING OUT...
            </h2>
          </div>
        </div>
      {/if}
    {/if}
  </ErrorBoundary>
</main>

<style>
  .logging-out-overlay {
    position: fixed;
    top: 0;
    left: 0;
    width: 100%;
    height: 100%;
    background: rgba(0, 0, 0, 1);
    z-index: 10000;
    display: flex;
    align-items: center;
    justify-content: center;
    box-sizing: border-box;
    padding: 1rem;
  }
  .logging-out-overlay .terminal-container {
    width: 95%;
    max-width: 500px;
    box-sizing: border-box;
    display: flex;
    flex-direction: column;
    align-items: center;
    justify-content: center;
  }

  .spinner-large {
    width: 60px;
    height: 60px;
    border: 4px solid rgba(57, 255, 20, 0.1);
    border-top: 4px solid var(--neon);
    border-radius: 50%;
    animation: spin 1s linear infinite;
    margin: 0 auto;
  }

  @keyframes spin {
    to {
      transform: rotate(360deg);
    }
  }

  .logout-text-svelte {
    font-size: 1.5rem;
    font-weight: 700;
    letter-spacing: 0.1em;
    text-shadow: 0 0 15px rgba(57, 255, 20, 0.5);
    color: var(--neon);
    margin-bottom: 0;
    white-space: nowrap;
    text-align: center;
  }
  @media (max-width: 480px) {
    .logout-text-svelte {
      font-size: 1.1rem;
      letter-spacing: 0.05em;
    }
    .logging-out-overlay .terminal-container {
      padding: 1.5rem !important;
    }
    .spinner-large {
      width: 40px !important;
      height: 40px !important;
    }
  }

  .pulse-text {
    animation: sv-pulse 2s cubic-bezier(0.4, 0, 0.6, 1) infinite;
  }

  @keyframes sv-pulse {
    0%, 100% {
      opacity: 1;
    }
    50% {
      opacity: .3;
    }
  }

  .flex {
    display: flex;
  }
  .justify-center {
    justify-content: center;
  }
  .gap-4 {
    gap: 1rem;
  }
  .p-12 {
    padding: 3rem;
  }
  .mb-8 {
    margin-bottom: 2rem;
  }

  main {
    min-height: 100vh;
  }

  .main-nav {
    position: sticky;
    top: 0;
    z-index: 100;
    display: flex;
    align-items: center;
    justify-content: space-between;
    padding: 1rem 2rem;
    margin: 1rem;
    border-radius: var(--radius);
  }

  .nav-brand {
    font-size: 1.25rem;
    font-weight: 700;
    letter-spacing: 0.1em;
    display: flex;
    align-items: center;
    gap: 1rem;
  }

  .badge-hardware {
    font-size: 0.6rem;
    background: rgba(57, 255, 20, 0.1);
    border: 1px solid var(--neon);
    color: var(--neon);
    padding: 0.2rem 0.5rem;
    border-radius: 4px;
    letter-spacing: 0.05em;
    animation: pulse 2s infinite;
  }

  @keyframes pulse {
    0% {
      opacity: 0.6;
    }
    50% {
      opacity: 1;
      text-shadow: 0 0 5px var(--neon);
    }
    100% {
      opacity: 0.6;
    }
  }

  .badge-emergency {
    font-size: 0.6rem;
    background: rgba(255, 0, 60, 0.1);
    border: 1px solid var(--critical);
    color: var(--critical);
    padding: 0.2rem 0.5rem;
    border-radius: 4px;
    letter-spacing: 0.05em;
    animation: pulse-emergency 2s infinite;
  }

  @keyframes pulse-emergency {
    0% {
      opacity: 0.6;
    }
    50% {
      opacity: 1;
      text-shadow: 0 0 5px var(--critical);
    }
    100% {
      opacity: 0.6;
    }
  }

  .nav-links {
    display: flex;
    gap: 0.5rem;
    flex-wrap: wrap;
  }

  .nav-links button {
    background: transparent;
    border: 1px solid rgba(57, 255, 20, 0.3);
    color: rgba(57, 255, 20, 0.7);
    padding: 0.5rem 1rem;
    font-family: var(--font-mono);
    font-size: 0.75rem;
    text-transform: uppercase;
    cursor: pointer;
    transition: all 0.3s var(--transition);
    border-radius: 4px;
  }

  .nav-links button:hover,
  .nav-links button.active {
    border-color: var(--neon);
    color: var(--neon);
    background: rgba(57, 255, 20, 0.05);
  }

  .btn-logout {
    border-color: var(--critical) !important;
    color: var(--critical) !important;
  }

  .btn-logout:hover {
    background: rgba(255, 0, 60, 0.1) !important;
  }

  .screen-container {
    padding: 0 1rem 2rem;
  }

  @media (max-width: 768px) {
    .main-nav {
      flex-direction: column;
      gap: 0.75rem;
      padding: 0.75rem;
      margin: 0.5rem;
    }

    .nav-links {
      width: 100%;
      justify-content: center;
    }

    .nav-brand {
      flex-wrap: wrap;
      justify-content: center;
      text-align: center;
    }

    .screen-container {
      padding: 0 0.5rem 2rem;
    }
  }

  @media (max-width: 480px) {
    .main-nav {
      margin: 0.5rem 0.25rem 0;
      padding: 0.6rem;
      gap: 0.5rem;
    }

    .nav-brand {
      font-size: 1rem;
      letter-spacing: 0.05em;
    }

    .nav-links button {
      font-size: 0.6rem;
      padding: 0.4rem 0.5rem;
      min-height: 36px;
    }

    .badge-hardware,
    .badge-emergency {
      font-size: 0.5rem;
      padding: 0.15rem 0.35rem;
    }

    .screen-container {
      padding: 0 0.25rem 1rem;
    }
  }
</style>
