import { expect, test } from '@playwright/test'

test('register, scan a repository, inspect guidance, and export findings', async ({ page }) => {
  const suffix = `${Date.now()}-${Math.floor(Math.random() * 10_000)}`
  const email = `playwright-${suffix}@example.test`

  await page.goto('/')
  await page.getByRole('button', { name: /create an account/i }).click()
  await page.getByLabel('Email address').fill(email)
  await page.getByLabel('Password').fill('Playwright-demo-password-123!')
  await page.getByRole('button', { name: 'Create account' }).click()
  await expect(page.getByRole('heading', { name: 'Good morning' })).toBeVisible()

  await page.getByRole('button', { name: 'Add repository' }).click()
  await page.getByLabel('Repository name').fill(`e2e-repository-${suffix}`)
  await page.getByRole('button', { name: 'Add repository' }).last().click()
  await expect(page.getByText(`e2e-repository-${suffix}`)).toBeVisible()

  const scanResponse = page.waitForResponse(
    response => response.request().method() === 'POST' && /\/scans$/.test(response.url()),
  )
  await page.getByRole('button', { name: 'Run demo scan' }).click()
  expect((await scanResponse).status()).toBe(201)

  await page.getByRole('button', { name: /Vulnerabilities/ }).click()
  await expect(page.getByRole('heading', { name: 'Hard-coded credential pattern (demonstration)' })).toBeVisible()
  const secretFinding = page.getByRole('article').filter({
    hasText: 'Hard-coded credential pattern (demonstration)',
  })
  await secretFinding.getByRole('button', { name: /Get remediation guidance/ }).click()
  await expect(secretFinding.getByText(/rotate the exposed value/i)).toBeVisible()

  await page.getByRole('button', { name: 'AI analyst' }).click()
  await page.getByLabel('Ask about this repository').fill('Which issue should I prioritize?')
  await page.getByRole('button', { name: 'Ask analyst' }).click()
  await expect(page.getByText(/deterministic-fallback/)).toBeVisible()

  await page.getByRole('button', { name: 'Reports' }).click()
  const [download, reportResponse] = await Promise.all([
    page.waitForEvent('download'),
    page.waitForResponse(response => /\/reports\/json$/.test(response.url())),
    page.getByRole('link', { name: /JSON report/ }).click(),
  ]).then(([download, response]) => [download, response] as const)
  expect(reportResponse.status()).toBe(200)
  expect(download.suggestedFilename()).toMatch(/\.json$/)

  const dimensions = await page.evaluate(() => ({
    viewport: document.documentElement.clientWidth,
    document: document.documentElement.scrollWidth,
  }))
  expect(dimensions.document).toBeLessThanOrEqual(dimensions.viewport + 1)
})
