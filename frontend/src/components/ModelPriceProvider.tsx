import { createContext, useCallback, useContext, useEffect, useMemo, useState, type ReactNode } from 'react'
import { api, type ModelPriceCatalog } from '@/api'
import {
  costForRole,
  costOfDetail,
  formatUsd,
  priceForRole,
  sumRoleCosts,
  type CostParts,
  type ModelPrice,
  type RoleModels,
  type UsageParts,
  type UsageRole,
} from '@/lib/modelPrices'

const EMPTY_ROLES: RoleModels = {
  worker: '',
  reviewer: '',
  observer: '',
  tools_builder: '',
}

type ModelPriceContextValue = {
  ready: boolean
  enabled: boolean
  models: ModelPrice[]
  roleModels: RoleModels
  error: string | null
  reload: () => Promise<void>
  costForRole: (role: UsageRole, usage: UsageParts | null | undefined) => CostParts | null
  sumCosts: (
    buckets: { role: UsageRole; usage: UsageParts | null | undefined }[],
  ) => CostParts | null
  costOfDetail: (detail: Parameters<typeof costOfDetail>[2]) => CostParts | null
  formatCost: (cost: number | null | undefined) => string
}

const DISABLED: ModelPriceContextValue = {
  ready: true,
  enabled: false,
  models: [],
  roleModels: EMPTY_ROLES,
  error: null,
  reload: async () => undefined,
  costForRole: () => null,
  sumCosts: () => null,
  costOfDetail: () => null,
  formatCost: () => '—',
}

const ModelPriceContext = createContext<ModelPriceContextValue | null>(null)

function normalizeCatalog(raw: ModelPriceCatalog): { models: ModelPrice[]; roleModels: RoleModels } {
  const models = (raw.models || [])
    .map((row) => ({
      model: (row.model || '').trim(),
      input: Number(row.input) || 0,
      output: Number(row.output) || 0,
      cached: Number(row.cached) || 0,
    }))
    .filter((row) => row.model)
  const roles = raw.role_models || {}
  return {
    models,
    roleModels: {
      worker: roles.worker || '',
      reviewer: roles.reviewer || '',
      observer: roles.observer || '',
      tools_builder: roles.tools_builder || '',
    },
  }
}

export function ModelPriceProvider({ children }: { children: ReactNode }) {
  const [models, setModels] = useState<ModelPrice[]>([])
  const [roleModels, setRoleModels] = useState<RoleModels>(EMPTY_ROLES)
  const [ready, setReady] = useState(false)
  const [error, setError] = useState<string | null>(null)

  const reload = useCallback(async () => {
    try {
      const catalog = await api.getModelPrices()
      const next = normalizeCatalog(catalog)
      setModels(next.models)
      setRoleModels(next.roleModels)
      setError(catalog.error || null)
    } catch (err) {
      setError(String(err))
    } finally {
      setReady(true)
    }
  }, [])

  useEffect(() => {
    void reload()
  }, [reload])

  const value = useMemo<ModelPriceContextValue>(() => {
    return {
      ready,
      enabled: models.length > 0,
      models,
      roleModels,
      error,
      reload,
      costForRole: (role, usage) => costForRole(models, roleModels, role, usage),
      sumCosts: (buckets) => sumRoleCosts(models, roleModels, buckets),
      costOfDetail: (detail) => costOfDetail(models, roleModels, detail),
      formatCost: (cost) => formatUsd(cost),
    }
  }, [ready, models, roleModels, error, reload])

  return <ModelPriceContext.Provider value={value}>{children}</ModelPriceContext.Provider>
}

export function useModelPrices(): ModelPriceContextValue {
  return useContext(ModelPriceContext) ?? DISABLED
}

export function roleHasPrice(models: ModelPrice[], roleModels: RoleModels, role: UsageRole): boolean {
  return priceForRole(models, roleModels, role) != null
}
