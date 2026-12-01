import { Button, Callout } from '@blueprintjs/core';
import { useCallback, useEffect, useState } from 'react';
import { useTranslation } from 'react-i18next';

import { AppToaster } from '@/common/toaster';
import { GetStaleCACount, RemoveStaleCAs } from 'wails/go/app/App';

export const STALE_CAS_SECTION_ID = 'settings-stale-cas';

/**
 * Warns about Zen root CAs from earlier installs that the system still trusts, such as ones left
 * behind when Zen was deleted without uninstalling its CA, and offers to remove them.
 */
export function StaleCAsNotice() {
  const { t } = useTranslation();
  const [count, setCount] = useState(0);
  const [loading, setLoading] = useState(false);

  const refresh = useCallback(async () => {
    try {
      setCount(await GetStaleCACount());
    } catch {
      // Logged by the backend. Without a count there is nothing to offer.
      setCount(0);
    }
  }, []);

  useEffect(() => {
    refresh();
  }, [refresh]);

  if (count === 0) {
    return null;
  }

  return (
    <Callout id={STALE_CAS_SECTION_ID} tabIndex={-1} intent="warning" title={t('settings.staleCAs.title', { count })}>
      <p>{t('settings.staleCAs.description')}</p>
      <p>{t('settings.staleCAs.sharedWarning')}</p>
      <Button
        intent="warning"
        loading={loading}
        onClick={async () => {
          setLoading(true);
          try {
            await RemoveStaleCAs();
            AppToaster.show({ message: t('settings.staleCAs.successMessage'), intent: 'success' });
          } catch (err) {
            AppToaster.show({ message: t('settings.staleCAs.errorMessage', { error: err }), intent: 'danger' });
          } finally {
            setLoading(false);
            await refresh();
          }
        }}
      >
        {t('settings.staleCAs.removeButton', { count })}
      </Button>
    </Callout>
  );
}
