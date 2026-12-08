import React, { useEffect, useState } from 'react';
import { apiRequest } from '../api/client';

export function PricingPage() {
  const [plans, setPlans] = useState([]);
  const [activeTier, setActiveTier] = useState('community');
  const [notice, setNotice] = useState('');

  const load = async () => {
    const res = await apiRequest('/api/billing/plans');
    setPlans(res.plans || []);
    setActiveTier(res.active_tier || 'community');
  };

  useEffect(() => {
    load().catch(() => {});
  }, []);

  const selectPlan = async (tier) => {
    const res = await apiRequest('/api/billing/select-plan', {
      method: 'POST',
      body: { tier },
    });
    setActiveTier(res.active_tier);
    setNotice(`Switched organization plan to ${res.plan.name} (${res.plan.billing_label}).`);
  };

  return (
    <div className="space-y-6">
      <div>
        <h3 className="text-base font-semibold text-white">Affordable Pricing for Small Businesses & Developers</h3>
        <p className="mt-1 text-xs text-slate-400">
          Transparent pricing with a forever-free self-hosted option and offline support.
        </p>
      </div>

      {notice && (
        <div className="rounded-lg border border-emerald-500/40 bg-emerald-500/10 px-4 py-2 text-xs text-emerald-300">
          {notice}
        </div>
      )}

      <div className="grid grid-cols-1 gap-5 md:grid-cols-3">
        {plans.map((plan) => {
          const isCurrent = plan.tier === activeTier;
          return (
            <div
              key={plan.tier}
              className={`flex flex-col justify-between rounded-2xl border p-6 ${
                isCurrent
                  ? 'border-indigo-500 bg-indigo-950/25 shadow-lg'
                  : 'border-slate-800 bg-slate-900/70'
              }`}
            >
              <div>
                <span className="inline-block rounded-full bg-slate-800 px-2.5 py-0.5 text-[11px] font-medium text-indigo-300">
                  {plan.badge}
                </span>
                <h4 className="mt-3 text-lg font-bold text-white">{plan.name}</h4>
                <p className="mt-1 text-2xl font-extrabold text-white">{plan.billing_label}</p>
                <ul className="mt-4 space-y-2 text-xs text-slate-300">
                  {plan.features.map((f) => (
                    <li key={f} className="flex items-start gap-2">
                      <span className="text-emerald-400">✓</span>
                      <span>{f}</span>
                    </li>
                  ))}
                </ul>
              </div>

              <button
                onClick={() => selectPlan(plan.tier)}
                disabled={isCurrent}
                className={`mt-6 w-full rounded-lg py-2.5 text-xs font-semibold transition ${
                  isCurrent
                    ? 'bg-emerald-600/20 text-emerald-300 border border-emerald-500/30'
                    : 'bg-indigo-600 text-white hover:bg-indigo-500'
                }`}
              >
                {isCurrent ? 'Current Plan' : `Select ${plan.name}`}
              </button>
            </div>
          );
        })}
      </div>
    </div>
  );
}
