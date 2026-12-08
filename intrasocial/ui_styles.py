"""Responsive, mobile-friendly, zero-emoji CSS styling for IntraSocial."""

from __future__ import annotations


def get_app_css() -> str:
    """Return clean corporate CSS optimized for desktop and mobile viewports."""
    return """
    <style>
        :root {
            --bg-surface: #ffffff;
            --bg-subtle: #f5f7fa;
            --bg-accent-soft: #eef4ff;
            --border-color: #dce2ec;
            --text-primary: #141b29;
            --text-secondary: #4e5d78;
            --accent-primary: #1f5eff;
            --accent-dark: #1646c4;
            --success-bg: #eaf6ee;
            --success-text: #155724;
            --warn-bg: #fff5e6;
            --warn-text: #7a4b00;
            --radius: 10px;
        }

        .block-container {
            max-width: 960px;
            padding-top: 1.25rem;
            padding-bottom: 3rem;
        }

        /* Clean corporate header bar */
        .is-header {
            background: var(--bg-surface);
            border: 1px solid var(--border-color);
            border-radius: var(--radius);
            padding: 1rem 1.25rem;
            margin-bottom: 1rem;
            display: flex;
            flex-wrap: wrap;
            justify-content: space-between;
            align-items: center;
            gap: 0.75rem;
        }

        .is-brand {
            font-size: 1.25rem;
            font-weight: 700;
            color: var(--text-primary);
            letter-spacing: -0.02em;
            margin: 0;
        }

        .is-subtitle {
            font-size: 0.85rem;
            color: var(--text-secondary);
            margin-top: 0.15rem;
        }

        .is-meta-row {
            display: flex;
            flex-wrap: wrap;
            gap: 0.45rem;
            align-items: center;
        }

        .is-badge {
            display: inline-block;
            padding: 0.22rem 0.6rem;
            border-radius: 999px;
            font-size: 0.76rem;
            font-weight: 600;
            border: 1px solid var(--border-color);
            background: var(--bg-subtle);
            color: var(--text-secondary);
        }

        .is-badge-accent {
            background: var(--bg-accent-soft);
            color: var(--accent-dark);
            border-color: #c9dbff;
        }

        .is-badge-ok {
            background: var(--success-bg);
            color: var(--success-text);
            border-color: #b7dfc2;
        }

        .is-badge-warn {
            background: var(--warn-bg);
            color: var(--warn-text);
            border-color: #f3d29b;
        }

        /* Post and directory cards */
        .is-card {
            background: var(--bg-surface);
            border: 1px solid var(--border-color);
            border-radius: var(--radius);
            padding: 1rem 1.15rem;
            margin-bottom: 0.75rem;
        }

        .is-card-pinned {
            border-left: 4px solid var(--accent-primary);
        }

        .is-card-title {
            font-size: 1.05rem;
            font-weight: 600;
            color: var(--text-primary);
            margin: 0 0 0.35rem 0;
        }

        .is-card-meta {
            font-size: 0.8rem;
            color: var(--text-secondary);
            margin-bottom: 0.65rem;
        }

        .is-card-body {
            font-size: 0.94rem;
            line-height: 1.55;
            color: var(--text-primary);
            white-space: pre-wrap;
            word-break: break-word;
        }

        /* Encrypted direct message bubbles */
        .is-msg-row {
            display: flex;
            flex-direction: column;
            margin-bottom: 0.65rem;
        }

        .is-msg-out {
            align-items: flex-end;
        }

        .is-msg-in {
            align-items: flex-start;
        }

        .is-msg-bubble {
            max-width: 82%;
            padding: 0.7rem 0.9rem;
            border-radius: var(--radius);
            border: 1px solid var(--border-color);
            font-size: 0.92rem;
            line-height: 1.45;
            word-break: break-word;
        }

        .is-msg-out .is-msg-bubble {
            background: var(--bg-accent-soft);
            border-color: #c9dbff;
            color: var(--text-primary);
        }

        .is-msg-in .is-msg-bubble {
            background: var(--bg-subtle);
            color: var(--text-primary);
        }

        .is-msg-meta {
            font-size: 0.74rem;
            color: var(--text-secondary);
            margin-top: 0.2rem;
        }

        /* Touch-friendly controls for mobile devices */
        div.stButton > button {
            min-height: 42px;
            border-radius: 8px;
            font-weight: 500;
        }

        @media (max-width: 768px) {
            .block-container {
                padding-left: 0.75rem;
                padding-right: 0.75rem;
                padding-top: 0.75rem;
            }
            .is-header {
                padding: 0.85rem;
            }
            .is-msg-bubble {
                max-width: 94%;
            }
        }
    </style>
    """
