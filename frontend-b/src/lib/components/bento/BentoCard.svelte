<script>
    export let area = 'a';
</script>

<div class="bento-card" style="grid-area: {area};">
    <slot></slot>
</div>

<style>
    .bento-card {
        background-color: var(--glass-bg);
        border: 1px solid var(--neon-glow);
        border-radius: 8px;
        padding: 1rem;
        backdrop-filter: blur(15px);
        -webkit-backdrop-filter: blur(15px);
        box-shadow: 0 0 10px rgba(57, 255, 20, 0.2);
    }
</style>
