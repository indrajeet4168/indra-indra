import { Component } from 'react';
import { ShieldAlert, RotateCcw } from 'lucide-react';
import { Button } from './ui/Button';

export default class ErrorBoundary extends Component {
  constructor(props) {
    super(props);
    this.state = { hasError: false, errorMessage: '' };
  }

  static getDerivedStateFromError(error) {
    return {
      hasError: true,
      errorMessage: error?.message || 'An unexpected UI error occurred.',
    };
  }

  render() {
    if (this.state.hasError) {
      return (
        <div className="h-full w-full flex items-center justify-center bg-background text-foreground p-6">
          <div className="max-w-md w-full rounded-xl border border-border bg-card p-6 text-center space-y-4">
            <div className="w-12 h-12 mx-auto rounded-full bg-danger/10 border border-danger/30 flex items-center justify-center">
              <ShieldAlert size={24} className="text-danger" />
            </div>
            <div className="space-y-1">
              <h1 className="text-base font-bold text-foreground">Something went wrong</h1>
              <p className="text-xs text-muted break-words">{this.state.errorMessage}</p>
            </div>
            <Button
              variant="default"
              size="md"
              onClick={() => window.location.reload()}
              aria-label="Reload application"
            >
              <RotateCcw size={14} />
              Reload Application
            </Button>
          </div>
        </div>
      );
    }

    return this.props.children;
  }
}

