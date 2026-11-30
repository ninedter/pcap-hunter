// @ts-check
import React from "react";

/**
 * Local error boundary for lazy-loaded screens and widgets.
 *
 * Isolates failed dynamic imports or render errors inside the workbench shell
 * so navigation and sibling panels stay usable. Automatically resets when
 * `resetKey` changes (for example, when the analyst switches screens).
 *
 * @extends {React.Component<{
 *   resetKey?: string | number,
 *   title?: string,
 *   description?: string,
 *   className?: string,
 *   onRetry?: () => void,
 *   children?: React.ReactNode,
 * }, {
 *   error: Error | null,
 *   prevResetKey: string | number | undefined,
 *   retryCount: number,
 * }>}
 */
export class ChunkErrorBoundary extends React.Component {
  /** @param {any} props */
  constructor(props) {
    super(props);
    this.state = { error: null, prevResetKey: props.resetKey, retryCount: 0 };
    this.handleRetry = this.handleRetry.bind(this);
  }

  /** @param {Error} error */
  static getDerivedStateFromError(error) {
    return { error };
  }

  /**
   * @param {{ resetKey?: string | number }} nextProps
   * @param {{ error: Error | null, prevResetKey: string | number | undefined }} prevState
   */
  static getDerivedStateFromProps(nextProps, prevState) {
    if (nextProps.resetKey !== prevState.prevResetKey) {
      return { error: null, prevResetKey: nextProps.resetKey };
    }
    return null;
  }

  handleRetry() {
    this.setState((current) => ({ error: null, retryCount: current.retryCount + 1 }));
    this.props.onRetry?.();
  }

  render() {
    if (!this.state.error) {
      return (
        <React.Fragment key={this.state.retryCount}>
          {this.props.children}
        </React.Fragment>
      );
    }

    const title = this.props.title || "This section could not be loaded";
    const description = this.props.description
      || "A workspace module failed to load, which can happen after a deployment update. Other sections remain usable.";
    const detail = this.state.error?.message || "Unexpected rendering error.";

    return (
      <section className={this.props.className || "panel chunk-error-panel"} role="alert">
        <h2>{title}</h2>
        <p>{description}</p>
        <p className="chunk-error-detail">{detail}</p>
        <div className="chunk-error-actions">
          <button type="button" className="button primary" onClick={this.handleRetry}>
            Try again
          </button>
          <button type="button" className="button secondary" onClick={() => window.location.reload()}>
            Reload workbench
          </button>
        </div>
      </section>
    );
  }
}
