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
        <h3 className="text-base font-bold text-[#2D1E18]">Deployment Plans &amp; Licensing</h3>
        <p className="mt-1 text-xs text-[#6E5045]">
          Transparent tiers with a forever-free self-hosted option and offline support.
        </p>
      </div>

      {notice && (
        <div className="rounded-xl border border-[#DBB06B] bg-[#FFF6E5] px-4 py-2 text-xs font-medium text-[#5C3D0E]">
          {notice}
        </div>
      )}

      <div className="grid grid-cols-1 gap-5 md:grid-cols-3">
        {plans.map((plan) => {
          const isCurrent = plan.tier === activeTier;
          return (
            <div
              key={plan.tier}
              className={`flex flex-col justify-between rounded-2xl border p-6 transition ${
                isCurrent
                  ? 'border-[#E39A7B] bg-gradient-to-br from-[#FFFDF9] to-[#FFF2E8] shadow-md'
                  : 'border-[#EED5BE] bg-[#FFFDF9]'
              }`}
            >
              <div>
                <span className="inline-block rounded-full bg-[#FFD3AC]/55 px-3 py-0.5 text-[11px] font-bold text-[#6E4523]">
                  {plan.badge}
                </span>
                <h4 className="mt-3 text-lg font-bold text-[#2D1E18]">{plan.name}</h4>
                <p className="mt-1 text-2xl font-extrabold text-[#2D1E18]">{plan.billing_label}</p>
                <ul className="mt-4 space-y-2 text-xs text-[#5C4339]">
                  {plan.features.map((f) => (
                    <li key={f} className="flex items-start gap-2">
                      <span className="font-bold text-[#9E4F30]">✓</span>
                      <span>{f}</span>
                    </li>
                  ))}
                </ul>
              </div>

              <button
                type="button"
                onClick={() => selectPlan(plan.tier)}
                disabled={isCurrent}
                className={`mt-6 w-full rounded-xl py-2.5 text-xs font-bold transition ${
                  isCurrent
                    ? 'bg-[#FFF6E5] text-[#5C3D0E] border border-[#DBB06B]'
                    : 'bg-[#E39A7B] text-[#2D1E18] hover:bg-[#d78665] cursor-pointer'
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
