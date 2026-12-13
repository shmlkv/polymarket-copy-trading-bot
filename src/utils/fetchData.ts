import axios, { AxiosError } from 'axios';
import { ENV } from '../config/env';

const sleep = (ms: number) => new Promise((resolve) => setTimeout(resolve, ms));

const DATA_API_V1_RE = /^https:\/\/data-api\.polymarket\.com\/(positions|activity|trades)(?=\?|$)/i;

const rewriteDataApiV2Url = (rawUrl: string): { url: string; endpoint: string | null } => {
    const match = rawUrl.match(DATA_API_V1_RE);
    if (!match) {
        return { url: rawUrl, endpoint: null };
    }
    const endpoint = match[1].toLowerCase();
    return {
        url: rawUrl.replace(DATA_API_V1_RE, `https://data-api.polymarket.com/v2/${endpoint}`),
        endpoint,
    };
};

const normalizeDataApiV2Row = (row: Record<string, unknown>, endpoint: string): Record<string, unknown> => {
    const out: Record<string, unknown> = { ...row };
    if (out.proxyWallet === undefined && row.proxy_wallet !== undefined) out.proxyWallet = row.proxy_wallet;
    if (out.asset === undefined && row.token_id !== undefined) out.asset = row.token_id;
    if (out.conditionId === undefined && row.condition_id !== undefined) out.conditionId = row.condition_id;
    if (out.eventSlug === undefined && row.event_slug !== undefined) out.eventSlug = row.event_slug;
    if (out.outcomeIndex === undefined && row.outcome_index !== undefined) out.outcomeIndex = row.outcome_index;
    if (out.profileImage === undefined && row.profile_image !== undefined) out.profileImage = row.profile_image;
    if (out.profileImageOptimized === undefined && row.profile_image_optimized !== undefined) {
        out.profileImageOptimized = row.profile_image_optimized;
    }

    if (endpoint === 'positions') {
        if (out.size === undefined && row.current_size !== undefined) out.size = Number(row.current_size);
        if (out.avgPrice === undefined && row.avg_price !== undefined) out.avgPrice = Number(row.avg_price);
        if (out.initialValue === undefined && row.total_cost_usdc !== undefined) {
            out.initialValue = Number(row.total_cost_usdc);
        }
        if (out.currentValue === undefined && row.current_value !== undefined) {
            out.currentValue = Number(row.current_value);
        }
        if (out.cashPnl === undefined && row.total_pnl !== undefined) out.cashPnl = Number(row.total_pnl);
        if (out.percentPnl === undefined && row.percent_pnl !== undefined) out.percentPnl = Number(row.percent_pnl);
        if (out.totalBought === undefined && row.total_size !== undefined) out.totalBought = Number(row.total_size);
        if (out.realizedPnl === undefined && row.realized_pnl !== undefined) {
            out.realizedPnl = Number(row.realized_pnl);
        }
        if (out.percentRealizedPnl === undefined && row.percent_realized_pnl !== undefined) {
            out.percentRealizedPnl = Number(row.percent_realized_pnl);
        }
        if (out.curPrice === undefined && row.current_price !== undefined) out.curPrice = Number(row.current_price);
        if (out.oppositeOutcome === undefined && row.opposite_outcome !== undefined) {
            out.oppositeOutcome = row.opposite_outcome;
        }
        if (out.oppositeAsset === undefined && row.opposite_token_id !== undefined) {
            out.oppositeAsset = row.opposite_token_id;
        }
        if (out.endDate === undefined && row.end_date !== undefined) out.endDate = row.end_date;
        if (out.negativeRisk === undefined && row.negative_risk !== undefined) out.negativeRisk = row.negative_risk;
    } else {
        if (out.usdcSize === undefined && row.usdc_size !== undefined) out.usdcSize = Number(row.usdc_size);
        if (out.transactionHash === undefined && row.transaction_hash !== undefined) {
            out.transactionHash = row.transaction_hash;
        }
    }
    return out;
};

const isNetworkError = (error: unknown): boolean => {
    if (axios.isAxiosError(error)) {
        const axiosError = error as AxiosError;
        const code = axiosError.code;
        return (
            code === 'ETIMEDOUT' ||
            code === 'ENETUNREACH' ||
            code === 'ECONNRESET' ||
            code === 'ECONNREFUSED' ||
            !axiosError.response
        );
    }
    return false;
};

const fetchData = async (url: string) => {
    const retries = ENV.NETWORK_RETRY_LIMIT;
    const timeout = ENV.REQUEST_TIMEOUT_MS;
    const retryDelay = 1000;
    const { url: resolvedUrl, endpoint } = rewriteDataApiV2Url(url);

    for (let attempt = 1; attempt <= retries; attempt++) {
        try {
            const response = await axios.get(resolvedUrl, {
                timeout,
                headers: {
                    'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36',
                },
                family: 4,
            });
            const payload = response.data;
            if (endpoint && payload && typeof payload === 'object' && !Array.isArray(payload) && Array.isArray(payload.data)) {
                return payload.data.map((item: unknown) =>
                    item && typeof item === 'object'
                        ? normalizeDataApiV2Row(item as Record<string, unknown>, endpoint)
                        : item
                );
            }
            return payload;
        } catch (error) {
            const isLastAttempt = attempt === retries;

            if (isNetworkError(error) && !isLastAttempt) {
                const delay = retryDelay * Math.pow(2, attempt - 1);
                console.warn(
                    `Network error (attempt ${attempt}/${retries}), retrying in ${delay / 1000}s...`
                );
                await sleep(delay);
                continue;
            }

            if (isLastAttempt && isNetworkError(error)) {
                console.error(
                    `Network timeout after ${retries} attempts:`,
                    axios.isAxiosError(error) ? error.code : 'Unknown error'
                );
            }
            throw error;
        }
    }
};

export default fetchData;
