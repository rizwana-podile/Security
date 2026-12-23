/**
 * @fileoverview SECUREGUARD Notifications Controller
 * User notification feeds, unread badges, mark as read, and batch cleanup.
 */

import { Response } from 'express';
import { queryParamsSchema } from '@secureguard/validation';
import { notificationService } from '@secureguard/notification-service';
import { AuthenticatedRequest } from '../middleware/auth';

export class NotificationsController {
  public static async getNotifications(req: AuthenticatedRequest, res: Response): Promise<void> {
    const params = queryParamsSchema.parse(req.query);
    const result = notificationService.getUserNotifications(req.user!.userId, params);
    const unreadCount = notificationService.getUnreadCount(req.user!.userId);

    res.status(200).json({
      success: true,
      data: {
        ...result,
        unreadCount
      },
      timestamp: new Date().toISOString()
    });
  }

  public static async getUnreadCount(req: AuthenticatedRequest, res: Response): Promise<void> {
    const count = notificationService.getUnreadCount(req.user!.userId);
    res.status(200).json({
      success: true,
      data: { unreadCount: count },
      timestamp: new Date().toISOString()
    });
  }

  public static async markAsRead(req: AuthenticatedRequest, res: Response): Promise<void> {
    const id = String(req.params.id || '').trim();
    if (!id || id.length > 128) {
      res.status(400).json({ success: false, error: 'Invalid notification identifier' });
      return;
    }
    const updated = notificationService.markAsRead(id, req.user!.userId);
    if (!updated) {
      res.status(404).json({ success: false, error: 'Notification not found' });
      return;
    }
    res.status(200).json({ success: true, data: updated, message: 'Marked as read' });
  }

  public static async markAllAsRead(req: AuthenticatedRequest, res: Response): Promise<void> {
    const count = notificationService.markAllAsRead(req.user!.userId);
    res.status(200).json({ success: true, message: `Marked ${count} notifications as read` });
  }

  public static async deleteNotification(req: AuthenticatedRequest, res: Response): Promise<void> {
    const id = String(req.params.id || '').trim();
    if (!id || id.length > 128) {
      res.status(400).json({ success: false, error: 'Invalid notification identifier' });
      return;
    }
    const success = notificationService.deleteNotification(id, req.user!.userId);
    if (!success) {
      res.status(404).json({ success: false, error: 'Notification not found' });
      return;
    }
    res.status(200).json({ success: true, message: 'Notification deleted' });
  }
}
