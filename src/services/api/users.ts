import { apiClient } from './client';
import { User } from '../../types';

export interface AdminUserUpdatePayload {
  newUserId?: string;
  name?: string;
  email?: string;
  password?: string;
  role?: string;
  status?: string;
  department?: string;
}

export interface CreateUserPayload {
  userId: string;
  name: string;
  email: string;
  password: string;
  role: string;
  department: string;
}

export const usersApi = {
  async getUsers(): Promise<User[]> {
    const response = await apiClient.get<User[]>('/users');
    return response.data;
  },

  async getUserById(id: string): Promise<User> {
    const response = await apiClient.get<User>(`/users/${id}`);
    return response.data;
  },

  async updateUser(id: string, payload: AdminUserUpdatePayload): Promise<User> {
    const response = await apiClient.put<User>(`/users/${id}`, payload);
    return response.data;
  },

  async createUser(payload: CreateUserPayload): Promise<User> {
    const response = await apiClient.post<User>('/users', payload);
    return response.data;
  },

  async deleteUser(id: string): Promise<{ status: string; userId: string }> {
    const response = await apiClient.delete<{ status: string; userId: string }>(`/users/${id}`);
    return response.data;
  },

  async resetPassword(id: string, newPassword: string): Promise<{ success: boolean; message: string }> {
    const response = await apiClient.post<{ success: boolean; message: string }>(`/users/${id}/reset-password`, { newPassword });
    return response.data;
  },

  async generatePassword(): Promise<{ generatedPassword: string; policy: string }> {
    const response = await apiClient.get<{ generatedPassword: string; policy: string }>('/users/generate-password');
    return response.data;
  },

  async revokeSessions(id: string): Promise<{ success: boolean; revokedSessions: number; message: string }> {
    const response = await apiClient.post<{ success: boolean; revokedSessions: number; message: string }>(`/users/${id}/revoke-sessions`);
    return response.data;
  },

  async getUserSessions(id: string): Promise<any[]> {
    const response = await apiClient.get<any[]>(`/users/${id}/sessions`);
    return response.data;
  },

  async getUserDevices(id: string): Promise<any[]> {
    const response = await apiClient.get<any[]>(`/users/${id}/devices`);
    return response.data;
  },

  async revokeDevice(id: string, deviceId: string): Promise<{ success: boolean; message: string }> {
    const response = await apiClient.delete<{ success: boolean; message: string }>(`/users/${id}/devices/${deviceId}`);
    return response.data;
  },

  async getRoles(): Promise<any[]> {
    const response = await apiClient.get<any[]>('/roles');
    return response.data;
  },

  async getPermissions(): Promise<any[]> {
    const response = await apiClient.get<any[]>('/permissions');
    return response.data;
  },

  async listTemporaryAccess(userId: string): Promise<any[]> {
    const response = await apiClient.get<any[]>(`/users/${encodeURIComponent(userId)}/temporary-access`);
    return response.data;
  },

  async grantTemporaryAccess(
    userId: string,
    payload: { permissionCode: string; reason: string; expiresInMinutes: number }
  ): Promise<any> {
    const response = await apiClient.post(`/users/${encodeURIComponent(userId)}/temporary-access`, payload);
    return response.data;
  },

  async revokeTemporaryAccess(userId: string, grantId: string): Promise<any> {
    const response = await apiClient.post(`/users/${encodeURIComponent(userId)}/temporary-access/${encodeURIComponent(grantId)}/revoke`, {});
    return response.data;
  },
};
