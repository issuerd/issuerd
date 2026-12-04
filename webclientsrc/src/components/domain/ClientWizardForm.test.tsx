// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Dmitry Andreev. <da@issuerd.org>

import { fireEvent, render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { describe, expect, it, vi } from 'vitest'
import ClientWizardForm from './ClientWizardForm'

vi.mock('../../api/hooks/useServerInfo', () => ({
  useServerInfo: () => ({
    data: {
      protocols: [
        { id: 'openid-connect', name: 'OpenID Connect', description: 'OIDC protocol' },
      ],
      client_authenticator_types: [
        {
          id: 'client-secret',
          name: 'Client Secret',
          description: 'Authenticate with client ID and secret',
        },
        {
          id: 'federated-jwt',
          name: 'Signed JWT — Federated (SPIFFE preview)',
          description: 'Externally issued JWT-SVID (SPIFFE preview)',
        },
      ],
    },
    isLoading: false,
  }),
}))

describe('ClientWizardForm SPIFFE policy', () => {
  it('excludes federated-jwt and directs administrators to the full edit page', () => {
    render(<ClientWizardForm onSubmit={vi.fn()} onCancel={vi.fn()} />)

    expect(screen.getByText(/Federated SPIFFE clients require provider and subject mappings/)).toBeInTheDocument()
    fireEvent.click(screen.getByLabelText('Client Authenticator'))
    expect(screen.queryByText('Signed JWT — Federated (SPIFFE preview)')).not.toBeInTheDocument()
    expect(screen.getByRole('option', { name: /Client Secret/ })).toBeInTheDocument()
  })

  it('completes ordinary client creation with configured values', async () => {
    const user = userEvent.setup()
    const onSubmit = vi.fn()
    render(<ClientWizardForm onSubmit={onSubmit} onCancel={vi.fn()} />)

    fireEvent.change(screen.getByLabelText('Client ID'), { target: { value: 'example-client' } })
    fireEvent.change(screen.getByLabelText('Name'), { target: { value: 'Example Client' } })
    await user.click(screen.getByRole('button', { name: 'Next' }))

    await screen.findByLabelText('Public Client')
    await user.click(screen.getByLabelText('Public Client'))
    await user.click(screen.getByLabelText('Consent Required'))
    await user.click(screen.getByRole('button', { name: 'Next' }))

    await screen.findByLabelText('Redirect URIs')
    fireEvent.change(screen.getByLabelText('Redirect URIs'), {
      target: { value: 'https://app.example.com/callback' },
    })
    fireEvent.keyDown(screen.getByLabelText('Redirect URIs'), { key: 'Enter' })
    fireEvent.change(screen.getByLabelText('Web Origins'), {
      target: { value: 'https://app.example.com' },
    })
    fireEvent.keyDown(screen.getByLabelText('Web Origins'), { key: 'Enter' })
    fireEvent.change(screen.getByLabelText('Default Scopes (one per line)'), {
      target: { value: 'openid\n profile \n\nroles' },
    })
    await user.click(screen.getByRole('button', { name: 'Next' }))

    expect(await screen.findByText('example-client')).toBeInTheDocument()
    expect(screen.getByText('Example Client')).toBeInTheDocument()
    await user.click(screen.getByRole('button', { name: 'Create' }))

    await vi.waitFor(() => expect(onSubmit).toHaveBeenCalledTimes(1))
    expect(onSubmit).toHaveBeenCalledWith({
      client_id: 'example-client',
      name: 'Example Client',
      protocol: 'openid-connect',
      client_authenticator_type: 'client-secret',
      public_client: true,
      enabled: true,
      consent_required: true,
      bearer_only: false,
      full_scope_allowed: false,
      redirect_uris: ['https://app.example.com/callback'],
      web_origins: ['https://app.example.com'],
      default_scopes: ['openid', 'profile', 'roles'],
      optional_scopes: [],
    })
  })
})
